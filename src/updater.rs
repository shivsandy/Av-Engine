use crate::{store::Store, updates::UpdatePolicy};
use std::{error::Error, io::Read, time::{Duration, Instant}};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
/// Wire format: 8-byte big-endian generation, 64-byte Ed25519 signature, TSV body.
pub fn refresh(store: &mut Store, endpoint: &str) -> Result<()> {
    let url = url::Url::parse(endpoint)?;
    if url.scheme() != "https" || url.host().is_none() || !url.username().is_empty() || url.password().is_some() { return Err("HTTPS endpoint required".into()); }
    let agent = ureq::AgentBuilder::new().redirects(0).timeout(Duration::from_secs(60)).build();
    let response = agent.get(endpoint).call()?;
    if response.status() != 200 { return Err("Unexpected HTTP status".into()); }
    const MAX: usize = 32 * 1024 * 1024 + 72;
    let mut bytes = Vec::new();
    response.into_reader().take((MAX + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() <= 72 || bytes.len() > MAX { return Err("Invalid snapshot length".into()); }
    let generation = i64::from_be_bytes(bytes[..8].try_into()?);
    store.install(generation, &bytes[72..], &bytes[8..72])
}
/// Blocking worker loop; run under an external supervisor. Stop flag is polled between requests.
pub fn run(store: &mut Store, endpoint: &str, stop: &std::sync::atomic::AtomicBool) {
    use std::sync::atomic::Ordering;
    let start = Instant::now();
    let mut policy = UpdatePolicy::default();
    while !stop.load(Ordering::Relaxed) {
        if policy.due(start.elapsed()) {
            match refresh(store, endpoint) {
                Ok(()) => policy.record_verified(start.elapsed()),
                Err(_) => { eprintln!("Signature refresh failed; retaining previous snapshot"); policy.record_failure(start.elapsed()); }
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}
