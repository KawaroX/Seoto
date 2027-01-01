//! Read only the current profile's choices. Never evaluate merge scripts,
//! fetch profile URLs or open the user's cache database for writing.
use crate::Engine;
use serde::Deserialize;
use std::path::Path;

#[derive(Deserialize)]
struct Profiles {
    current: String,
    items: Vec<Item>,
}
#[derive(Deserialize)]
struct Item {
    uid: String,
    selected: Option<Vec<Choice>>,
}
#[derive(Deserialize)]
struct Choice {
    name: String,
    now: String,
}

pub async fn restore(root: &Path, engine: &Engine) {
    let Some(data) = std::fs::read_to_string(root.join("profiles.yaml"))
        .ok()
        .and_then(|text| serde_saphyr::from_str::<Profiles>(&text).ok())
    else {
        eprintln!("Verge selections unavailable, using YAML defaults");
        return;
    };
    let choices = data
        .items
        .into_iter()
        .find(|p| p.uid == data.current)
        .and_then(|p| p.selected)
        .unwrap_or_default();
    let mut count = 0;
    for c in &choices {
        let Some(p) = engine.map.get(c.name.as_str()) else {
            continue;
        };
        // A last-displayed automatic winner must not become a permanent pin.
        if let Some(selector) = p.selection().filter(|s| !s.can_unfix()) {
            if selector.set(&c.now).await.is_ok() {
                count += 1
            }
        }
    }
    println!("Restored {count} manual selections from Verge");
}
