//! Exact indicator matching for explicitly trusted local imports.
use std::{collections::HashSet, io::{self, BufRead}, net::IpAddr};
#[derive(Default)]
pub struct Indicators {
    hashes: HashSet<String>,
    urls: HashSet<String>,
    ips: HashSet<IpAddr>,
    generation: u64,
    networks: Vec<ipnet::IpNet>,
}
impl Indicators {
    /// Replaces the in-memory snapshot only after the entire input validates.
    /// Caller must authenticate the source and generation independently.
    pub fn replace(&mut self, generation: u64, mut reader: impl BufRead) -> io::Result<()> {
        fn invalid() -> io::Error { io::Error::new(io::ErrorKind::InvalidData, "Invalid indicator snapshot") }
        if generation <= self.generation { return Err(invalid()); }
        let mut next = Self { generation, ..Self::default() };
        let mut total = 0usize;
        loop {
            let mut line = String::new();
            let n = std::io::Read::take(&mut reader, 8193).read_line(&mut line)?;
            if n == 0 { break; }
            total += n;
            if n > 8192 || total > 32 * 1024 * 1024 { return Err(invalid()); }
            let line = line.trim_end_matches(['\r','\n']);
            let (kind, value) = line.split_once('\t').ok_or_else(invalid)?;
            if value.is_empty() || value.chars().any(char::is_control) { return Err(invalid()); }
            match kind {
                "sha256" if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) => { next.hashes.insert(value.to_ascii_lowercase()); }
                "url" if (value.starts_with("https://") || value.starts_with("http://")) && !value.chars().any(char::is_whitespace) => { next.urls.insert(normalize_url(value).ok_or_else(invalid)?); }
                "cidr" => { next.networks.push(value.parse().map_err(|_| invalid())?); }
                "ip" => { next.ips.insert(value.parse().map_err(|_| invalid())?); }
                _ => return Err(invalid()),
            }
        }
        if next.hashes.is_empty() && next.urls.is_empty() && next.ips.is_empty() && next.networks.is_empty() { return Err(invalid()); }
        *self = next;
        Ok(())
    }
    pub fn has_hash(&self, hash: &str) -> bool { self.hashes.contains(&hash.to_ascii_lowercase()) }
    pub fn has_url(&self, url: &str) -> bool { normalize_url(url).is_some_and(|u| self.urls.contains(&u)) }
    pub fn has_ip(&self, ip: IpAddr) -> bool { self.ips.contains(&ip) || self.networks.iter().any(|n| n.contains(&ip)) }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn matches_and_preserves() {
        let mut db = Indicators::default();
        db.replace(1, &b"url\thttps://example.invalid/test\nip\t192.0.2.1\n"[..]).unwrap();
        assert!(db.has_url("https://example.invalid/test"));
        assert!(db.has_ip("192.0.2.1".parse().unwrap()));
        assert!(db.replace(2, &b"bad\n"[..]).is_err());
        assert!(db.replace(1, &b"ip\t192.0.2.2\n"[..]).is_err());
        assert!(db.has_url("https://example.invalid/test"));
    }
    #[test] fn hash_match() {
        let mut db = Indicators::default();
        let hash = "a".repeat(64);
        db.replace(1, format!("sha256\t{hash}\n").as_bytes()).unwrap();
        assert!(db.has_hash(&hash.to_uppercase()));
    }
    #[test] fn rejects_empty() { assert!(Indicators::default().replace(1, &b""[..]).is_err()); }
}

fn normalize_url(value: &str) -> Option<String> {
    let mut url = url::Url::parse(value).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host().is_none() || !url.username().is_empty() || url.password().is_some() { return None; }
    url.set_fragment(None);
    Some(url.to_string())
}
#[cfg(test)]
mod normalization_tests {
    use super::*;
    #[test] fn normalized_url_and_network() {
        let mut db = Indicators::default();
        db.replace(1, &b"url\thttps://EXAMPLE.invalid:443/a\ncidr\t192.0.2.0/24\n"[..]).unwrap();
        assert!(db.has_url("https://example.invalid/a#fragment"));
        assert!(db.has_ip("192.0.2.42".parse().unwrap()));
        assert!(!db.has_ip("192.0.3.42".parse().unwrap()));
    }
}
