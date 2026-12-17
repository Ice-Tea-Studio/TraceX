use std::collections::HashMap;
use std::sync::OnceLock;

static EN_US: OnceLock<HashMap<String, String>> = OnceLock::new();

fn catalog() -> &'static HashMap<String, String> {
    EN_US.get_or_init(|| {
        serde_json::from_str(include_str!("../assets/locales/en-US.json"))
            .expect("en-US locale catalog must be valid JSON")
    })
}

/// Resolve a content key from the active locale catalog.
pub fn t<'a>(key: &'a str) -> &'a str {
    match catalog().get(key) {
        Some(value) => value.as_str(),
        None => key,
    }
}
