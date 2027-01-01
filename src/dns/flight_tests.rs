//! End-to-end checks for the resolver path used by the DNS listener.
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{A, AAAA, CNAME},
    },
    serialize::binary::{BinDecodable, BinEncodable},
};
use meow_dns::{DnsClient, Resolver};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

const WAIT: Duration = Duration::from_secs(3);
const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 8);

#[test]
fn address_queries_do_not_reserve_idle_transport_state() {
    use meow_dns::server::DnsServer;
    use std::mem::size_of_val;

    let client = Arc::new(DnsClient::udp("127.0.0.1:53".parse().unwrap()));
    let resolver = Resolver::from_clients(vec![Arc::clone(&client)], true);
    // These futures are embedded once per request. Allow ample variation
    // across compilers but catch inlining the entire generic relay or a
    // second copy of the TLS exchange into each idle task.
    let listener = size_of_val(&DnsServer::handle_query(&[], &resolver));
    let upstream = size_of_val(&client.query("example.test", RecordType::A));
    assert!(listener < 8192, "DNS listener future grew to {listener} B");
    assert!(upstream < 6144, "DNS client future grew to {upstream} B");
}

async fn setup(ipv6: bool) -> (UdpSocket, Resolver) {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = Arc::new(DnsClient::udp(upstream.local_addr().unwrap()));
    (upstream, Resolver::from_clients(vec![client], ipv6))
}

async fn receive(upstream: &UdpSocket) -> (Message, SocketAddr) {
    let mut packet = [0; 512];
    let (size, addr) = upstream.recv_from(&mut packet).await.unwrap();
    let req = Message::from_bytes(&packet[..size]).unwrap();
    let mut reply = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
    reply.add_query(req.queries[0].clone());
    (reply, addr)
}

async fn send(upstream: &UdpSocket, reply: &Message, addr: SocketAddr) {
    upstream
        .send_to(&reply.to_bytes().unwrap(), addr)
        .await
        .unwrap();
}

fn a(name: Name, ip: Ipv4Addr, ttl: u32) -> Record {
    Record::from_rdata(name, ttl, RData::A(A(ip)))
}

async fn no_extra_queries(upstream: &UdpSocket) {
    assert!(
        timeout(Duration::from_millis(40), receive(upstream))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cancelled_owner_hands_one_query_to_all_waiters() {
    let (server, r) = setup(false).await;
    let host = "shared.test";
    let mut owner = Box::pin(r.lookup_ipv4(host));
    tokio::select! {
        _ = &mut owner => panic!("unanswered lookup returned early"),
        ready = timeout(WAIT, receive(&server)) => { ready.unwrap(); },
    }
    let mut waiters: Vec<_> = (0..32).map(|_| Box::pin(r.lookup_ipv4(host))).collect();
    for waiter in &mut waiters {
        assert!(futures::poll!(waiter).is_pending());
    }
    drop(owner);
    let serve = async {
        let (mut reply, addr) = receive(&server).await;
        assert_eq!(reply.queries[0].query_type(), RecordType::A);
        reply.add_answer(a(reply.queries[0].name.clone(), IP, 120));
        send(&server, &reply, addr).await;
    };
    let (results, ()) = timeout(WAIT, async {
        tokio::join!(futures::future::join_all(waiters), serve)
    })
    .await
    .unwrap();
    assert!(results.iter().all(|v| *v == Some(IpAddr::V4(IP))));
    assert_eq!(r.lookup_ipv4(host).await, Some(IP.into()));
    no_extra_queries(&server).await;
}

#[tokio::test]
async fn direct_answers_check_peer_id_question_owner_class_family_and_ttl() {
    let (server, r) = setup(false).await;
    let stray = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let serve = async {
        let (mut reply, addr) = receive(&server).await;
        let name = Name::from_ascii("DiReCt.TeSt.").unwrap();
        let other = Name::from_ascii("unrelated.test.").unwrap();
        let mut wrong = reply.clone();
        wrong.add_answer(a(name.clone(), Ipv4Addr::LOCALHOST, 12));
        send(&stray, &wrong, addr).await;
        wrong.metadata.id ^= 1;
        send(&server, &wrong, addr).await;
        wrong.metadata.id ^= 1;
        wrong.queries[0].name = other.clone();
        send(&server, &wrong, addr).await;
        let mut ch = a(name.clone(), Ipv4Addr::LOCALHOST, 11);
        ch.dns_class = DNSClass::CH;
        reply.add_answer(ch);
        reply.add_answer(a(other, Ipv4Addr::LOCALHOST, 14));
        reply.add_answer(Record::from_rdata(
            name.clone(),
            15,
            RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
        ));
        reply.add_answer(a(name.clone(), IP, 130));
        reply.add_answer(a(name, Ipv4Addr::new(192, 0, 2, 9), 70));
        send(&server, &reply, addr).await;
    };
    let (result, ()) = timeout(WAIT, async {
        tokio::join!(r.lookup_ipv4_with_ttl("direct.test"), serve)
    })
    .await
    .unwrap();
    assert_eq!(result, Some((IP.into(), Duration::from_secs(70))));
    no_extra_queries(&server).await;
}

#[tokio::test]
async fn alias_and_negative_queries_remain_separate_by_family() {
    let (server, r) = setup(true).await;
    let serve = async {
        let mut peers = Vec::new();
        for _ in 0..2 {
            peers.push(receive(&server).await);
        }
        assert_ne!(peers[0].1, peers[1].1);
        for (mut reply, addr) in peers {
            match reply.queries[0].query_type() {
                RecordType::A => {
                    let target = Name::from_ascii("target.test.").unwrap();
                    reply.add_answer(a(target.clone(), IP, 120));
                    reply.add_answer(Record::from_rdata(
                        reply.queries[0].name.clone(),
                        50,
                        RData::CNAME(CNAME(target)),
                    ));
                }
                RecordType::AAAA => reply.metadata.response_code = ResponseCode::NXDomain,
                _ => unreachable!(),
            }
            send(&server, &reply, addr).await;
        }
    };
    let host = "alias.test";
    let (v4, v6, ()) = timeout(WAIT, async {
        tokio::join!(r.lookup_ipv4_with_ttl(host), r.lookup_ipv6(host), serve)
    })
    .await
    .unwrap();
    assert_eq!(v4, Some((IP.into(), Duration::from_secs(50))));
    assert!(v6.is_none());
    assert_eq!(r.lookup_ipv4(host).await, Some(IP.into()));
    assert!(r.lookup_ipv6(host).await.is_none());
    no_extra_queries(&server).await;
}
