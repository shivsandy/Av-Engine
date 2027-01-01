#![forbid(unsafe_code)]
use av_engine::{store::Store, updater};
use ed25519_dalek::VerifyingKey;
use std::{error::Error, sync::atomic::AtomicBool};
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 4 { return Err("Usage: av-update <database> <trusted-public-key-file> <https-endpoint>".into()); }
    let key: [u8;32] = std::fs::read(&args[2])?.try_into().map_err(|_| "Expected raw 32-byte Ed25519 public key")?;
    let mut store = Store::open(std::path::Path::new(&args[1]), VerifyingKey::from_bytes(&key)?)?;
    updater::run(&mut store, &args[3], &AtomicBool::new(false));
    Ok(())
}
