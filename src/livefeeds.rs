//! Downloads are staged, not authenticated signature snapshots.
use std::{error::Error, io::Read, time::Duration};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
#[derive(Clone, Copy)]
pub enum Feed { OpenPhish, SpamhausDrop }
impl Feed {
    pub fn download(self) -> Result<String> {
        let endpoint = match self {
            Self::OpenPhish => "https://openphish.com/feed.txt",
            Self::SpamhausDrop => "https://www.spamhaus.org/drop/drop.txt",
        };
        let response = ureq::AgentBuilder::new().redirects(0).timeout(Duration::from_secs(60)).build().get(endpoint).call()?;
        if response.status() != 200 { return Err("Unexpected HTTP status".into()); }
        let mut body = String::new();
        response.into_reader().take(8 * 1024 * 1024 + 1).read_to_string(&mut body)?;
        self.normalize(&body)
    }
    pub fn normalize(self, body: &str) -> Result<String> {
        if body.len() > 8 * 1024 * 1024 { return Err("Feed too large".into()); }
        let mut output = String::new();
        for line in body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(';') && !l.starts_with('#')) {
            match self {
                Self::OpenPhish => {
                    let url = url::Url::parse(line)?;
                    if !matches!(url.scheme(),"http"|"https") || url.host().is_none() || !url.username().is_empty() || url.password().is_some() || line.chars().any(char::is_control) { return Err("Invalid URL".into()); }
                    output.push_str(&format!("url\t{url}\n"));
                }
                Self::SpamhausDrop => {
                    let cidr: ipnet::IpNet = line.split_whitespace().next().ok_or("Missing CIDR")?.parse()?;
                    output.push_str(&format!("cidr\t{cidr}\n"));
                }
            }
        }
        let mut db = crate::intel::Indicators::default();
        db.replace(1,output.as_bytes())?;
        Ok(output)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn staged_feeds() {
        assert_eq!(Feed::OpenPhish.normalize("https://example.invalid/a\n").unwrap(),"url\thttps://example.invalid/a\n");
        assert_eq!(Feed::SpamhausDrop.normalize("; header\n192.0.2.0/24 ; SBL123\n").unwrap(),"cidr\t192.0.2.0/24\n");
        assert!(Feed::OpenPhish.normalize("<html>").is_err());
    }
}
