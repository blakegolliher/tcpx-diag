//! Targeting & filtering. A flow matches if ALL specified filters match;
//! matching happens in userspace after decode. (design §8)

use crate::netlink::Sample;
use anyhow::{bail, Result};
use std::collections::HashSet;
use std::net::IpAddr;

/// A set of constraints; a flow matches when every *non-empty* constraint
/// admits it. Built incrementally from CLI args. Empty filter ⇒ match all.
#[derive(Default)]
pub struct Filter {
    /// Remote (dport) ports. Empty = any.
    dports: HashSet<u16>,
    /// Local (sport) ports — server vantage. Empty = any.
    sports: HashSet<u16>,
    /// Remote addresses (resolved from --host / bare IPs). Empty = any.
    hosts: HashSet<IpAddr>,
    /// Pin a single socket inode. None = any.
    inode: Option<u32>,
}

/// Map a protocol preset to its default remote port set. (design §8)
pub fn preset_ports(proto: &str) -> Result<&'static [u16]> {
    Ok(match proto {
        "nfs" => &[2049],
        "s3" => &[443, 9000, 80],
        "http" => &[80],
        "https" => &[443],
        other => bail!("unknown --proto preset '{other}' (expected nfs|s3|http|https)"),
    })
}

impl Filter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_dports(&mut self, ports: impl IntoIterator<Item = u16>) -> &mut Self {
        self.dports.extend(ports);
        self
    }

    pub fn add_sports(&mut self, ports: impl IntoIterator<Item = u16>) -> &mut Self {
        self.sports.extend(ports);
        self
    }

    pub fn set_inode(&mut self, inode: u32) -> &mut Self {
        self.inode = Some(inode);
        self
    }

    /// Resolve a `--host` entry: a bare IP matches directly; a name resolves via
    /// getaddrinfo to ALL A/AAAA records (NFS/S3 often sit behind several VIPs).
    /// (design §8)
    pub fn add_host(&mut self, spec: &str) -> Result<&mut Self> {
        if let Ok(ip) = spec.parse::<IpAddr>() {
            self.hosts.insert(ip);
            return Ok(self);
        }
        use std::net::ToSocketAddrs;
        // Port 0 is a placeholder; we only keep the resolved IP.
        let resolved: Vec<IpAddr> = (spec, 0u16).to_socket_addrs()?.map(|sa| sa.ip()).collect();
        if resolved.is_empty() {
            bail!("--host '{spec}' resolved to no addresses");
        }
        self.hosts.extend(resolved);
        Ok(self)
    }

    pub fn is_empty(&self) -> bool {
        self.dports.is_empty()
            && self.sports.is_empty()
            && self.hosts.is_empty()
            && self.inode.is_none()
    }

    /// True if the sample passes every specified filter.
    pub fn matches(&self, s: &Sample) -> bool {
        if let Some(ino) = self.inode {
            if s.inode != ino {
                return false;
            }
        }
        if !self.dports.is_empty() && !self.dports.contains(&s.tuple.dport) {
            return false;
        }
        if !self.sports.is_empty() && !self.sports.contains(&s.tuple.sport) {
            return false;
        }
        if !self.hosts.is_empty() && !self.hosts.contains(&s.tuple.daddr) {
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{FourTuple, Sample};
    use crate::types::TcpInfo;
    use std::time::Instant;

    fn sample(saddr: &str, sport: u16, daddr: &str, dport: u16, inode: u32) -> Sample {
        Sample {
            t: Instant::now(),
            tuple: FourTuple {
                saddr: saddr.parse().unwrap(),
                sport,
                daddr: daddr.parse().unwrap(),
                dport,
            },
            inode,
            state: 1,
            info: TcpInfo::default(),
            skmem: Default::default(),
            bbr: None,
        }
    }

    #[test]
    fn empty_filter_matches_everything() {
        let f = Filter::new();
        assert!(f.is_empty());
        assert!(f.matches(&sample("10.0.0.1", 5, "10.0.0.2", 2049, 1)));
    }

    #[test]
    fn dport_filter() {
        let mut f = Filter::new();
        f.add_dports([2049]);
        assert!(!f.is_empty());
        assert!(f.matches(&sample("10.0.0.1", 5, "10.0.0.2", 2049, 1)));
        assert!(!f.matches(&sample("10.0.0.1", 5, "10.0.0.2", 443, 1)));
    }

    #[test]
    fn all_constraints_must_match() {
        // host + dport both set: a flow needs both.
        let mut f = Filter::new();
        f.add_dports([2049]);
        f.add_host("10.0.0.9").unwrap();
        assert!(f.matches(&sample("10.0.0.1", 5, "10.0.0.9", 2049, 1)));
        assert!(!f.matches(&sample("10.0.0.1", 5, "10.0.0.9", 443, 1))); // wrong port
        assert!(!f.matches(&sample("10.0.0.1", 5, "10.0.0.8", 2049, 1))); // wrong host
    }

    #[test]
    fn inode_pin() {
        let mut f = Filter::new();
        f.set_inode(42);
        assert!(f.matches(&sample("10.0.0.1", 5, "10.0.0.2", 2049, 42)));
        assert!(!f.matches(&sample("10.0.0.1", 5, "10.0.0.2", 2049, 43)));
    }

    #[test]
    fn host_accepts_bare_ip() {
        let mut f = Filter::new();
        f.add_host("192.0.2.10").unwrap();
        assert!(f.matches(&sample("10.0.0.1", 5, "192.0.2.10", 80, 1)));
    }

    #[test]
    fn preset_ports_known_and_unknown() {
        assert_eq!(preset_ports("nfs").unwrap(), &[2049]);
        assert_eq!(preset_ports("https").unwrap(), &[443]);
        assert!(preset_ports("smtp").is_err());
    }
}
