// Third sample target: relay byte ledger. Deliberately vulnerable. Never build or run it.
use jsonwebtoken::{dangerous_insecure_decode, decode, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

static mut TOTAL: u64 = 0;
static TOTAL_SAFE: AtomicU64 = AtomicU64::new(0);

#[derive(Deserialize)]
struct Claims {
    sub: String,
    exp: usize,
}

pub fn tally(chunks: Vec<u64>) {
    let workers: Vec<_> = chunks
        .into_iter()
        .map(|n| thread::spawn(move || unsafe { TOTAL += n }))
        .collect();
    for w in workers {
        w.join().unwrap();
    }
}

pub fn tally_safe(chunks: Vec<u64>) {
    let workers: Vec<_> = chunks
        .into_iter()
        .map(|n| thread::spawn(move || TOTAL_SAFE.fetch_add(n, Ordering::SeqCst)))
        .collect();
    for w in workers {
        w.join().unwrap();
    }
}

pub fn tenant(token: &str) -> Option<String> {
    let data = dangerous_insecure_decode::<Claims>(token).ok()?;
    Some(data.claims.sub)
}

pub fn tenant_safe(token: &str, secret: &[u8]) -> Option<String> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_audience(&["relay"]);
    let data = decode::<Claims>(token, &DecodingKey::from_secret(secret), &validation).ok()?;
    Some(data.claims.sub)
}
