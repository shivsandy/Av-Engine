use crate::intel::Indicators;
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{params, Connection, OptionalExtension};
use std::error::Error;
type Result<T> = std::result::Result<T, Box<dyn Error>>;
pub struct Store { conn: Connection, key: VerifyingKey }
impl Store {
    pub fn open(path: &std::path::Path, key: VerifyingKey) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS snapshot (id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL, body BLOB NOT NULL, signature BLOB NOT NULL)")?;
        Ok(Self { conn, key })
    }
    fn verify(&self, generation: i64, body: &[u8], signature: &[u8]) -> Result<Indicators> {
        if generation <= 0 || body.len() > 32 * 1024 * 1024 { return Err("Invalid snapshot size or generation".into()); }
        let mut message = b"AV-ENGINE-SNAPSHOT-V1\0".to_vec();
        message.extend_from_slice(&generation.to_be_bytes());
        message.extend_from_slice(body);
        self.key.verify_strict(&message, &Signature::from_slice(signature)?)?;
        let mut db = Indicators::default();
        db.replace(generation as u64, body)?;
        Ok(db)
    }
    pub fn install(&mut self, generation: i64, body: &[u8], signature: &[u8]) -> Result<()> {
        self.verify(generation, body, signature)?;
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let old: Option<i64> = tx.query_row("SELECT generation FROM snapshot WHERE id=1", [], |r| r.get(0)).optional()?;
        if old.is_some_and(|v| generation <= v) { return Err("Snapshot rollback or replay".into()); }
        tx.execute("INSERT INTO snapshot VALUES(1,?1,?2,?3) ON CONFLICT(id) DO UPDATE SET generation=excluded.generation,body=excluded.body,signature=excluded.signature", params![generation,body,signature])?;
        tx.commit()?;
        Ok(())
    }
    pub fn load(&self) -> Result<Option<Indicators>> {
        let row = self.conn.query_row("SELECT generation,body,signature FROM snapshot WHERE id=1", [], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,Vec<u8>>(2)?))).optional()?;
        row.map(|(g,b,s)| self.verify(g,&b,&s)).transpose()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test] fn signed_transaction() {
        let key = SigningKey::from_bytes(&[7;32]);
        let mut store = Store::open(std::path::Path::new(":memory:"),key.verifying_key()).unwrap();
        let body = b"ip\t192.0.2.1\n";
        let mut msg = b"AV-ENGINE-SNAPSHOT-V1\0".to_vec();
        msg.extend_from_slice(&1i64.to_be_bytes());
        msg.extend_from_slice(body);
        let sig = key.sign(&msg).to_bytes();
        store.install(1,body,&sig).unwrap();
        assert!(store.install(1,body,&sig).is_err());
        assert!(store.install(2,body,&sig).is_err());
        assert!(store.load().unwrap().unwrap().has_ip("192.0.2.1".parse().unwrap()));
    }
}
