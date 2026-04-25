use std::collections::{HashMap, HashSet};
use libp2p::{Multiaddr, PeerId};

pub struct PeerBook {
    peers: HashMap<PeerId, HashSet<Multiaddr>>,
}

impl PeerBook {
    pub fn new() -> Self {
        Self {
            peers: HashMap::new(),
        }
    }

    pub fn merge(&mut self, peer: PeerId, addrs: impl IntoIterator<Item = Multiaddr>) {
        let entry = self.peers.entry(peer).or_default();
        for addr in addrs {
            entry.insert(addr);
        }
    }

    pub fn addrs(&self, peer: &PeerId) -> Vec<Multiaddr> {
        self.peers.get(peer).map(|s| s.iter().cloned().collect()).unwrap_or_default()
    }

    pub fn all_peers(&self) -> Vec<(PeerId, Vec<Multiaddr>)> {
        let mut result: Vec<(PeerId, Vec<Multiaddr>)> = self.peers
            .iter()
            .map(|(id, addrs)| {
                let mut sorted_addrs: Vec<Multiaddr> = addrs.iter().cloned().collect();
                sorted_addrs.sort_by_key(|a| a.to_string());
                (*id, sorted_addrs)
            })
            .collect();
        result.sort_by_key(|(id, _)| id.to_bytes());
        result
    }

    /// Extension point for persistence wired in Phase 3.2 once 3.8a lands.
    #[allow(dead_code)]
    pub fn snapshot(&self) -> Vec<(PeerId, Vec<Multiaddr>)> {
        self.all_peers()
    }
}

/// Sorts by: private IPv4 first (10/8, 172.16/12, 192.168/16, fc00/7), then IPv6 link-local, then everything else.
pub fn lan_first(addrs: &[Multiaddr]) -> Vec<Multiaddr> {
    let mut sorted = addrs.to_vec();
    sorted.sort_by_key(|addr| {
        let mut score = 100; // Default score for "everything else"

        for protocol in addr.iter() {
            match protocol {
                libp2p::multiaddr::Protocol::Ip4(ip) => {
                    if ip.is_private() || ip.is_loopback() {
                        score = 10;
                    }
                }
                libp2p::multiaddr::Protocol::Ip6(ip) => {
                    if ip.is_loopback() {
                        score = 10;
                    } else if (ip.segments()[0] & 0xffc0) == 0xfe80 {
                        // link-local
                        score = 20;
                    } else if (ip.segments()[0] & 0xfe00) == 0xfc00 {
                        // unique local
                        score = 10;
                    }
                }
                _ => {}
            }
        }
        score
    });
    sorted
}
