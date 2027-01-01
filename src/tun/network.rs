//! Event-driven macOS network changes and an optional supplemental resolver.
//! The DNS key is session-owned. No persistent per-service DNS setting is
//! edited, backed up or restored over a subsequent user/VPN change.
use anyhow::{Result, ensure};
use futures::FutureExt;
use std::{ffi::c_void, net::Ipv4Addr, ptr};
use tokio::sync::Notify;

type Ref = *const c_void;
const NULL: Ref = ptr::null();
const DNS_KEYS: &str = "<string>State:/Network/Service/[^/]+/DNS</string>";
static CHANGE: Notify = Notify::const_new();

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(object: Ref);
    fn CFEqual(a: Ref, b: Ref) -> u8;
    fn CFGetTypeID(object: Ref) -> usize;
    fn CFArrayGetTypeID() -> usize;
    fn CFArrayGetCount(array: Ref) -> isize;
    fn CFArrayGetValueAtIndex(array: Ref, i: isize) -> Ref;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFDictionaryGetCount(dict: Ref) -> isize;
    fn CFDictionaryGetKeysAndValues(dict: Ref, keys: *mut Ref, values: *mut Ref);
    fn CFDictionaryGetValue(dict: Ref, key: Ref) -> Ref;
    fn CFDataCreate(allocator: Ref, bytes: *const u8, count: isize) -> Ref;
    fn CFPropertyListCreateWithData(
        allocator: Ref,
        data: Ref,
        options: usize,
        format: *mut isize,
        error: *mut Ref,
    ) -> Ref;
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(
        allocator: Ref,
        name: Ref,
        callback: extern "C" fn(Ref, Ref, *mut c_void),
        context: *mut c_void,
    ) -> Ref;
    fn SCDynamicStoreSetNotificationKeys(store: Ref, keys: Ref, patterns: Ref) -> u8;
    fn SCDynamicStoreSetDispatchQueue(store: Ref, queue: Ref) -> u8;
    fn SCDynamicStoreAddTemporaryValue(store: Ref, key: Ref, value: Ref) -> u8;
    fn SCDynamicStoreCopyValue(store: Ref, key: Ref) -> Ref;
    fn SCDynamicStoreCopyMultiple(store: Ref, keys: Ref, patterns: Ref) -> Ref;
}

unsafe extern "C" {
    fn dispatch_get_global_queue(priority: isize, flags: usize) -> Ref;
}

// The callback never dereferences a task or a store context. A late callback
// can at most schedule one extra verification for the successor generation.
extern "C" fn changed(_: Ref, _: Ref, _: *mut c_void) {
    CHANGE.notify_one();
}

pub(super) async fn changed_network() {
    coalesce(&CHANGE, std::time::Duration::from_millis(180)).await;
}

async fn coalesce(events: &Notify, delay: std::time::Duration) {
    events.notified().await;
    tokio::time::sleep(delay).await;
    // IPv4, router and DNS updates from a single transition often arrive
    // separately. Notify retains at most one more permit during the wait.
    // The caller reads a fresh snapshot immediately after this returns,
    // so only a notification *after* this point needs another wakeup.
    let _ = events.notified().now_or_never();
}

struct Object(Ref);
impl Object {
    // SAFETY: callers only pass Create/Copy results, each carrying +1 ownership.
    unsafe fn take(raw: Ref) -> Result<Self> {
        ensure!(
            !raw.is_null(),
            "could not obtain SystemConfiguration object"
        );
        Ok(Self(raw))
    }
    // All strings fed here are literals or a decimal process id, never YAML.
    fn plist(body: &str) -> Result<Self> {
        let xml = format!(r#"<?xml version="1.0"?><plist version="1.0">{body}</plist>"#);
        // SAFETY: CFDataCreate copies the live bytes, both Create results
        // are owned, and the property list is immutable.
        unsafe {
            let data = Self::take(CFDataCreate(NULL, xml.as_ptr(), xml.len() as isize))?;
            Self::take(CFPropertyListCreateWithData(
                NULL,
                data.0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
            ))
        }
    }
}
impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: each non-null Create/Copy reference is released exactly once.
        unsafe { CFRelease(self.0) }
    }
}

pub(super) struct Monitor {
    // The session must close before releasing the resolver loop guard.
    // Struct fields are dropped in declaration order.
    store: Object,
    dns: Option<TemporaryDns>,
}

struct TemporaryDns {
    key: Object,
    value: Object,
}

impl Drop for TemporaryDns {
    fn drop(&mut self) {
        meow_dns::set_tun_dns_guard_exclusions(Vec::new());
    }
}

fn resolver_key() -> String {
    format!(
        "<string>State:/Network/Service/seoto-{}/DNS</string>",
        std::process::id()
    )
}

// A split DNS service has a more specific suffix and remains authoritative.
// Do not compete with a second VPN that already claims every domain.
fn check_domains(services: &Object, own_key: &Object) -> Result<()> {
    let domains = Object::plist("<string>SupplementalMatchDomains</string>")?;
    let root = Object::plist("<string></string>")?;
    let dot = Object::plist("<string>.</string>")?;
    // SAFETY: services is an immutable CF property list held throughout the
    // scan. Check container types before dereferencing, size both buffers by
    // the dictionary count, and borrow entries only within this scope.
    unsafe {
        ensure!(
            CFGetTypeID(services.0) == CFDictionaryGetTypeID(),
            "invalid DNS service list"
        );
        let count = usize::try_from(CFDictionaryGetCount(services.0))?;
        let mut keys = vec![NULL; count];
        let mut values = vec![NULL; count];
        CFDictionaryGetKeysAndValues(services.0, keys.as_mut_ptr(), values.as_mut_ptr());
        for (key, value) in keys.into_iter().zip(values) {
            if CFEqual(key, own_key.0) != 0 || CFGetTypeID(value) != CFDictionaryGetTypeID() {
                continue;
            }
            let list = CFDictionaryGetValue(value, domains.0);
            if list.is_null() || CFGetTypeID(list) != CFArrayGetTypeID() {
                continue;
            }
            for i in 0..CFArrayGetCount(list) {
                let suffix = CFArrayGetValueAtIndex(list, i);
                ensure!(
                    CFEqual(suffix, root.0) == 0 && CFEqual(suffix, dot.0) == 0,
                    "another macOS supplemental resolver handles every domain"
                );
            }
        }
    }
    Ok(())
}

// SAFETY: a single task owns and operates the session, with no pointers into
// Rust state registered with configd. The callback only touches static Notify.
unsafe impl Send for Monitor {}

impl Monitor {
    pub fn new() -> Result<Self> {
        let title = Object::plist("<string>Seoto TUN</string>")?;
        let keys = Object::plist("<array><string>State:/Network/Global/IPv4</string></array>")?;
        let patterns = Object::plist(&format!(
            "<array><string>State:/Network/Interface/[^/]+/IPv4</string>{DNS_KEYS}</array>",
        ))?;
        // SAFETY: the three CF objects are immutable and stay live throughout
        // setup. There is no callback context to outlive this scope.
        unsafe {
            let store = Object::take(SCDynamicStoreCreate(
                NULL,
                title.0,
                changed,
                ptr::null_mut(),
            ))?;
            ensure!(
                SCDynamicStoreSetNotificationKeys(store.0, keys.0, patterns.0) != 0,
                "cannot subscribe to macOS interface changes"
            );
            let queue = dispatch_get_global_queue(0, 0);
            ensure!(
                !queue.is_null() && SCDynamicStoreSetDispatchQueue(store.0, queue) != 0,
                "cannot deliver macOS network change notifications"
            );
            Ok(Self { store, dns: None })
        }
    }

    fn check_resolvers(&self, key: &Object) -> Result<()> {
        let patterns = Object::plist(&format!("<array>{DNS_KEYS}</array>"))?;
        // SAFETY: the session and the array of patterns are both retained
        // throughout CopyMultiple, which returns an owned dictionary.
        let services =
            unsafe { Object::take(SCDynamicStoreCopyMultiple(self.store.0, NULL, patterns.0))? };
        check_domains(&services, key)
    }

    pub fn publish_dns(&mut self) -> Result<()> {
        let key = Object::plist(&resolver_key())?;
        self.check_resolvers(&key)?;
        // Match the root only. More specific supplemental VPN suffixes win.
        // The utun peer is reserved; lwIP answers both TCP and UDP port 53.
        let value = Object::plist(
            "<dict>
            <key>ServerAddresses</key><array><string>198.18.0.2</string></array>
            <key>SupplementalMatchDomains</key><array><string></string></array>
            <key>SupplementalMatchOrders</key><array><integer>100000</integer></array>
            </dict>",
        )?;
        meow_dns::set_tun_dns_guard_exclusions(vec![
            Ipv4Addr::new(198, 18, 0, 1).into(),
            Ipv4Addr::new(198, 18, 0, 2).into(),
        ]);
        let dns = self.dns.insert(TemporaryDns { key, value });
        // First publication must establish ownership even if a preexisting
        // service happens to have the exact same value.
        // SAFETY: all three CF references are retained by this monitor.
        ensure!(
            unsafe { SCDynamicStoreAddTemporaryValue(self.store.0, dns.key.0, dns.value.0) } != 0,
            "cannot acquire temporary macOS DNS service"
        );
        self.check_dns()
    }

    // configd may restart. Only add an absent key, never overwrite another
    // session's value. A changed key is no longer ours and must be left alone.
    pub fn check_dns(&self) -> Result<()> {
        let Some(TemporaryDns { key, value }) = self.dns.as_ref() else {
            return Ok(());
        };
        self.check_resolvers(key)?;
        // SAFETY: key is a CFString and value a CFDictionary. The store
        // outlives every synchronous call. A successful Copy returns +1.
        unsafe {
            let mut found = SCDynamicStoreCopyValue(self.store.0, key.0);
            if found.is_null() {
                ensure!(
                    SCDynamicStoreAddTemporaryValue(self.store.0, key.0, value.0) != 0,
                    "cannot publish temporary macOS DNS service"
                );
                found = SCDynamicStoreCopyValue(self.store.0, key.0);
            }
            let actual = Object::take(found)?;
            ensure!(
                CFEqual(actual.0, value.0) != 0,
                "temporary macOS DNS service changed ownership"
            );
        }
        Ok(())
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        // SAFETY: passing NULL unschedules the live store. CFRelease immediately
        // after Drop closes this session, removing only its temporary values.
        if unsafe { SCDynamicStoreSetDispatchQueue(self.store.0, NULL) } == 0 {
            eprintln!("Could not unschedule macOS network notifications");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn network_burst_needs_only_one_snapshot() {
        let events = Notify::new();
        events.notify_one();
        let batch = coalesce(&events, std::time::Duration::from_millis(5));
        tokio::pin!(batch);
        assert!(batch.as_mut().now_or_never().is_none());
        for _ in 0..8 {
            events.notify_one();
        }
        batch.await;
        assert!(events.notified().now_or_never().is_none());
        events.notify_one();
        assert!(events.notified().now_or_never().is_some());
    }

    #[test]
    fn preserve_split_dns_and_reject_another_root_resolver() {
        // Exercise only in-memory CoreFoundation property lists, never configd.
        let key = Object::plist("<string>own</string>").unwrap();
        for (name, domain, expected) in [
            ("vpn", "internal.test", true),
            ("vpn", "", false),
            ("vpn", ".", false),
            ("own", "", true),
        ] {
            let services = Object::plist(&format!(
                "<dict><key>{name}</key><dict><key>SupplementalMatchDomains</key>
                <array><string>{domain}</string></array></dict></dict>",
            ))
            .unwrap();
            assert_eq!(check_domains(&services, &key).is_ok(), expected);
        }
    }
}
