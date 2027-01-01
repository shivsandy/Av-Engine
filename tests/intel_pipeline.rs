use av_engine::{store::Store, hashscan::HashScanner, ScanProvider, Verdict};
use ed25519_dalek::{Signer, SigningKey};
#[test]
fn signed_snapshot_to_detection() {
    let key = SigningKey::from_bytes(&[9;32]);
    let mut store = Store::open(std::path::Path::new(":memory:"),key.verifying_key()).unwrap();
    let body = b"sha256\tba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n";
    let mut message = b"AV-ENGINE-SNAPSHOT-V1\0".to_vec();
    message.extend_from_slice(&1i64.to_be_bytes());
    message.extend_from_slice(body);
    store.install(1,body,&key.sign(&message).to_bytes()).unwrap();
    let db = store.load().unwrap().unwrap();
    assert!(matches!(HashScanner(&db).scan(b"abc"),Verdict::Detected(_)));
}
