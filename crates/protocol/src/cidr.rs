//! Source networks accepted by one restricted enrollment invitation.

use std::net::IpAddr;

/// Maximum number of supplied source CIDRs, before deduplication.
pub const MAX_INVITE_SOURCE_CIDRS: usize = 32;
/// Maximum byte length of the comma-separated source CIDRs.
pub const MAX_INVITE_SOURCE_CIDR_BYTES: usize = 512;

/// A validated, nonempty list of source networks in first-occurrence order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteSourceCidrs(Vec<(IpAddr, u8)>);

impl InviteSourceCidrs {
    /// Validates limits and CIDR syntax, normalizes IP addresses and removes duplicates.
    pub fn parse<'a>(values: impl IntoIterator<Item = &'a str>) -> Result<Self, &'static str> {
        let mut networks = Vec::new();
        let mut total_bytes = 0;
        for (index, value) in values.into_iter().enumerate() {
            if index >= MAX_INVITE_SOURCE_CIDRS {
                return Err("at most 32 source CIDRs are allowed");
            }
            total_bytes += value.len().saturating_add(usize::from(index != 0));
            if total_bytes > MAX_INVITE_SOURCE_CIDR_BYTES {
                return Err("source CIDRs must fit in 512 bytes including separators");
            }
            let network = parse_cidr(value)?;
            if !networks.contains(&network) {
                networks.push(network);
            }
        }
        if networks.is_empty() {
            return Err("at least one source CIDR is required");
        }
        Ok(Self(networks))
    }

    /// Renders the canonical networks for signing and display.
    pub fn to_strings(&self) -> Vec<String> {
        self.0
            .iter()
            .map(|(address, prefix)| format!("{address}/{prefix}"))
            .collect()
    }

    /// Returns whether any network contains the TCP peer address.
    pub fn contains(&self, peer: IpAddr) -> bool {
        let peer = peer.to_canonical();
        self.0.iter().any(|&(network, prefix)| {
            network.is_ipv4() == peer.is_ipv4() && network == masked_address(peer, prefix)
        })
    }
}

fn parse_cidr(value: &str) -> Result<(IpAddr, u8), &'static str> {
    const INVALID_CIDR: &str = "source CIDR must be an IPv4 or IPv6 address with a valid prefix";
    let (address, prefix) = value.split_once('/').ok_or(INVALID_CIDR)?;
    let address: IpAddr = address.parse().map_err(|_| INVALID_CIDR)?;
    if !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(INVALID_CIDR);
    }
    let prefix: u8 = prefix.parse().map_err(|_| INVALID_CIDR)?;
    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        return Err(INVALID_CIDR);
    }
    if masked_address(address, prefix) != address {
        return Err("source CIDR must have zero host bits");
    }
    // A mapped IPv6 network with zero host bits necessarily has a prefix of at
    // least 96. Give it the same meaning as the corresponding IPv4 network.
    let canonical = address.to_canonical();
    let prefix = if address.is_ipv6() && canonical.is_ipv4() {
        prefix - 96
    } else {
        prefix
    };
    Ok((canonical, prefix))
}

fn masked_address(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(address) => {
            let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
            IpAddr::V4((address.to_bits() & mask).into())
        }
        IpAddr::V6(address) => {
            let mask = u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0);
            IpAddr::V6((address.to_bits() & mask).into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_matches_source_cidrs_in_either_family() {
        let networks = InviteSourceCidrs::parse([
            "192.0.2.0/24",
            "::FFFF:C000:0200/120",
            "2001:DB8::/32",
            "198.51.100.7/32",
            "2001:db9::1/128",
        ])
        .unwrap();
        assert_eq!(
            networks.to_strings(),
            [
                "192.0.2.0/24",
                "2001:db8::/32",
                "198.51.100.7/32",
                "2001:db9::1/128"
            ]
        );
        for (address, expected) in [
            ("192.0.2.0", true),
            ("192.0.2.255", true),
            ("::ffff:192.0.2.1", true),
            ("192.0.3.0", false),
            ("2001:db8:ffff::1", true),
            ("198.51.100.7", true),
            ("198.51.100.8", false),
            ("2001:db9::1", true),
            ("2001:db9::2", false),
            ("::192.0.2.1", false),
        ] {
            assert_eq!(
                networks.contains(address.parse().unwrap()),
                expected,
                "{address}"
            );
        }
    }

    #[test]
    fn zero_prefix_matches_only_its_canonical_ip_family() {
        let all_v4 = InviteSourceCidrs::parse(["::ffff:0:0/96"]).unwrap();
        assert_eq!(all_v4.to_strings(), ["0.0.0.0/0"]);
        let all_v6 = InviteSourceCidrs::parse(["::/0"]).unwrap();
        for (address, v4) in [
            ("203.0.113.4", true),
            ("::ffff:203.0.113.4", true),
            ("2001:db8::1", false),
        ] {
            let peer = address.parse().unwrap();
            assert_eq!(all_v4.contains(peer), v4);
            assert_eq!(all_v6.contains(peer), !v4);
        }
    }

    #[test]
    fn rejects_invalid_networks_and_bounds_input_before_deduplication() {
        for value in [
            "",
            "192.0.2.1/24",
            "192.0.2.0/33",
            "192.0.2.0/+24",
            "192.0.2.0/-1",
            "192.0.2.0",
            "192.0.2.0:22/24",
            "192.0.*.0/24",
            "example.test/24",
            "192.0.2.0/24 ",
            "2001:db8::1/64",
            "2001:db8::/129",
            "[2001:db8::]/32",
            "fe80::%eth0/64",
            "::ffff:192.0.2.0/95",
        ] {
            assert!(InviteSourceCidrs::parse([value]).is_err(), "{value}");
        }
        assert!(InviteSourceCidrs::parse([]).is_err());
        assert!(InviteSourceCidrs::parse(["::/0"; 32]).is_ok());
        assert!(InviteSourceCidrs::parse(["::/0"; 33]).is_err());

        let long = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128";
        // Twelve 43-byte entries plus eleven separators total 527 bytes.
        assert!(InviteSourceCidrs::parse([long; 11]).is_ok());
        assert!(InviteSourceCidrs::parse([long; 12]).is_err());
    }
}
