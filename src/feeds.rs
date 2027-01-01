//! Provider catalog; registration does not imply a live integration.
pub const SOURCES: [(&str, &str); 15] = [
("ClamAV","file signatures"),("MalwareBazaar","hashes"),("URLhaus","URLs"),
("YARA Signature Base","rules"),("ThreatFox","indicators"),("PhishTank","URLs"),
("OpenPhish","URLs"),("Google Safe Browsing","URLs"),("Feodo Tracker","IPs"),
("Spamhaus DROP","CIDRs"),("AlienVault OTX","indicators"),("Emerging Threats Open","network rules"),
("Sigma","event rules"),("Elastic Detection Rules","event rules"),("YARAify","rules")];
