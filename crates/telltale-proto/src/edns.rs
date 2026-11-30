//! EDNS(0) OPT pseudo-record (RFC 6891). REQ: DNS-005.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ParseError;
use crate::consts::{MIN_UDP_PAYLOAD, opt};

/// A parsed OPT record from a query, borrowing its options from the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edns<'a> {
    /// Requestor's UDP payload size, raised to 512 if smaller (RFC 6891 §6.2.5).
    pub udp_payload: u16,
    /// Upper 8 bits of the extended RCODE.
    pub ext_rcode: u8,
    pub version: u8,
    /// DNSSEC OK bit.
    pub dnssec_ok: bool,
    /// Raw option bytes (sequence of code/length/value), already validated for framing.
    pub options: &'a [u8],
}

impl<'a> Edns<'a> {
    /// Parses the OPT fixed fields: `class` = UDP size, `ttl` = ext-rcode/version/flags.
    pub(crate) fn from_parts(class: u16, ttl: u32, rdata: &'a [u8]) -> Result<Self, ParseError> {
        validate_options(rdata)?;
        let [ext_rcode, version, flags_hi, _] = ttl.to_be_bytes();
        Ok(Self {
            udp_payload: class.max(MIN_UDP_PAYLOAD),
            ext_rcode,
            version,
            dnssec_ok: flags_hi & 0x80 != 0,
            options: rdata,
        })
    }

    /// Iterates `(code, value)` pairs.
    pub fn iter(&self) -> OptionIter<'a> {
        OptionIter { rest: self.options }
    }

    /// Value of the first option with `code`.
    pub fn option(&self, code: u16) -> Option<&'a [u8]> {
        self.iter().find(|(c, _)| *c == code).map(|(_, v)| v)
    }

    /// EDNS Client Subnet option value (RFC 7871).
    pub fn client_subnet(&self) -> Option<&'a [u8]> {
        self.option(opt::ECS)
    }

    /// DNS cookie option value (RFC 7873).
    pub fn cookie(&self) -> Option<&'a [u8]> {
        self.option(opt::COOKIE)
    }

    /// Client MAC from dnsmasq's `add-mac` option (6 bytes), for client identification (FLT-006).
    pub fn client_mac(&self) -> Option<[u8; 6]> {
        self.option(opt::DNSMASQ_MAC)
            .and_then(|v| <[u8; 6]>::try_from(v).ok())
    }

    /// The single host address of an EDNS Client Subnet option (RFC 7871 §6): FAMILY 1 with
    /// SOURCE PREFIX-LENGTH 32, or FAMILY 2 with 128, SCOPE 0 and a full-length address. Any
    /// other shape, or more than one ECS option, gives `None`. IPv4-mapped IPv6 is the IPv4.
    // REQ: FLT-006 (ADR-212)
    pub fn client_host(&self) -> Option<IpAddr> {
        let mut found = None;
        for (code, value) in self {
            if code != opt::ECS {
                continue;
            }
            if found.is_some() {
                return None;
            }
            found = Some(value);
        }
        match found? {
            [0, 1, 32, 0, a, b, c, d] => Some(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d))),
            [0, 2, 128, 0, rest @ ..] => {
                let octets = <[u8; 16]>::try_from(rest).ok()?;
                Some(IpAddr::V6(Ipv6Addr::from(octets)).to_canonical())
            }
            _ => None,
        }
    }

    /// TelltaleDNS loop-detection tag, if present (`spec/04` §7).
    pub fn loop_tag(&self) -> Option<&'a [u8]> {
        self.option(opt::TELLTALE_LOOP)
    }
}

impl<'a> IntoIterator for &Edns<'a> {
    type Item = (u16, &'a [u8]);
    type IntoIter = OptionIter<'a>;
    fn into_iter(self) -> OptionIter<'a> {
        self.iter()
    }
}

/// Iterator over EDNS options (`code`, `value`).
#[derive(Clone, Debug)]
pub struct OptionIter<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for OptionIter<'a> {
    type Item = (u16, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        let (code, len, rest) = match self.rest {
            [c0, c1, l0, l1, rest @ ..] => (
                u16::from_be_bytes([*c0, *c1]),
                usize::from(u16::from_be_bytes([*l0, *l1])),
                rest,
            ),
            _ => return None,
        };
        let value = rest.get(..len)?;
        self.rest = &rest[len..];
        Some((code, value))
    }
}

fn validate_options(mut rdata: &[u8]) -> Result<(), ParseError> {
    while !rdata.is_empty() {
        let [_, _, l0, l1, rest @ ..] = rdata else {
            return Err(ParseError::BadOption);
        };
        let len = usize::from(u16::from_be_bytes([*l0, *l1]));
        rdata = rest.get(len..).ok_or(ParseError::BadOption)?;
    }
    Ok(())
}

/// EDNS parameters for a response we write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdnsOut<'a> {
    /// Our advertised UDP payload size (DNS-005, default 1232).
    pub udp_payload: u16,
    pub dnssec_ok: bool,
    /// Extended DNS Error to attach: info code + UTF-8 extra text (RFC 8914). REQ: DNS-013.
    pub ede: Option<(u16, &'a str)>,
}

impl EdnsOut<'_> {
    pub const fn new(udp_payload: u16) -> Self {
        Self {
            udp_payload,
            dnssec_ok: false,
            ede: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_005_option_iteration_and_validation() {
        let rdata = [
            0x00, 0x0A, 0x00, 0x02, 0xAB, 0xCD, // cookie
            0xFD, 0xE9, 0x00, 0x06, 1, 2, 3, 4, 5, 6, // dnsmasq MAC
        ];
        let e = Edns::from_parts(4096, 0x0000_8000, &rdata).unwrap();
        assert!(e.dnssec_ok);
        assert_eq!(e.udp_payload, 4096);
        assert_eq!(e.cookie(), Some(&[0xAB, 0xCD][..]));
        assert_eq!(e.client_mac(), Some([1, 2, 3, 4, 5, 6]));
        assert_eq!(e.client_subnet(), None);
        assert_eq!(e.iter().count(), 2);
        assert_eq!(
            Edns::from_parts(512, 0, &[0, 8, 0, 9, 1]),
            Err(ParseError::BadOption)
        );
        assert_eq!(Edns::from_parts(100, 0, &[]).unwrap().udp_payload, 512);
    }

    /// Frames one option as `code | length | value`.
    fn opt_bytes(code: u16, value: &[u8]) -> Vec<u8> {
        let mut v = code.to_be_bytes().to_vec();
        v.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        v.extend_from_slice(value);
        v
    }

    fn ecs(family: u16, source: u8, scope: u8, addr: &[u8]) -> Vec<u8> {
        let mut v = family.to_be_bytes().to_vec();
        v.extend_from_slice(&[source, scope]);
        v.extend_from_slice(addr);
        v
    }

    fn host(rdata: &[u8]) -> Option<IpAddr> {
        Edns::from_parts(1232, 0, rdata).unwrap().client_host()
    }

    fn host_of(value: &[u8]) -> Option<IpAddr> {
        host(&opt_bytes(opt::ECS, value))
    }

    const V6: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
    ];

    #[test]
    fn flt_006_ecs_host_v4_full_prefix() {
        assert_eq!(
            host_of(&ecs(1, 32, 0, &[192, 0, 2, 7])),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))
        );
    }

    #[test]
    fn flt_006_ecs_host_v6_full_prefix() {
        assert_eq!(
            host_of(&ecs(2, 128, 0, &V6)),
            Some(IpAddr::V6(Ipv6Addr::from(V6)))
        );
    }

    #[test]
    fn flt_006_ecs_host_v4_mapped_is_canonical() {
        let mapped = Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped().octets();
        assert_eq!(
            host_of(&ecs(2, 128, 0, &mapped)),
            Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)))
        );
    }

    #[test]
    fn flt_006_ecs_host_ignores_shorter_prefixes() {
        assert_eq!(host_of(&ecs(1, 24, 0, &[192, 0, 2])), None);
        assert_eq!(host_of(&ecs(1, 24, 0, &[192, 0, 2, 0])), None);
        assert_eq!(host_of(&ecs(2, 56, 0, &V6[..7])), None);
        assert_eq!(host_of(&ecs(2, 56, 0, &V6)), None);
        assert_eq!(host_of(&ecs(1, 0, 0, &[])), None);
        assert_eq!(host_of(&ecs(2, 0, 0, &[])), None);
    }

    #[test]
    fn flt_006_ecs_host_ignores_wrong_address_length() {
        assert_eq!(host_of(&ecs(1, 32, 0, &[192, 0, 2])), None);
        assert_eq!(host_of(&ecs(1, 32, 0, &[192, 0, 2, 7, 1])), None);
        assert_eq!(host_of(&ecs(1, 32, 0, &V6)), None);
        assert_eq!(host_of(&ecs(2, 128, 0, &[192, 0, 2, 7])), None);
        assert_eq!(host_of(&ecs(2, 128, 0, &V6[..15])), None);
    }

    #[test]
    fn flt_006_ecs_host_ignores_unknown_family() {
        for family in [0, 3, 0xFFFF] {
            assert_eq!(host_of(&ecs(family, 32, 0, &[192, 0, 2, 7])), None);
            assert_eq!(host_of(&ecs(family, 128, 0, &V6)), None);
        }
    }

    #[test]
    fn flt_006_ecs_host_ignores_nonzero_scope() {
        assert_eq!(host_of(&ecs(1, 32, 32, &[192, 0, 2, 7])), None);
        assert_eq!(host_of(&ecs(1, 32, 1, &[192, 0, 2, 7])), None);
        assert_eq!(host_of(&ecs(2, 128, 64, &V6)), None);
    }

    #[test]
    fn flt_006_ecs_host_ignores_truncated_option() {
        let full = ecs(1, 32, 0, &[192, 0, 2, 7]);
        for len in 0..4 {
            assert_eq!(host_of(&full[..len]), None, "value length {len}");
        }
    }

    #[test]
    fn flt_006_ecs_host_ignores_duplicate_options() {
        let one = opt_bytes(opt::ECS, &ecs(1, 32, 0, &[192, 0, 2, 7]));
        let two = opt_bytes(opt::ECS, &ecs(1, 32, 0, &[192, 0, 2, 8]));
        assert_eq!(host(&[one.clone(), one.clone()].concat()), None);
        assert_eq!(host(&[one.clone(), two].concat()), None);
        let short = opt_bytes(opt::ECS, &ecs(1, 24, 0, &[192, 0, 2]));
        assert_eq!(host(&[one, short].concat()), None);
    }

    #[test]
    fn flt_006_ecs_host_among_other_options() {
        let rdata = [
            opt_bytes(opt::COOKIE, &[1, 2, 3, 4, 5, 6, 7, 8]),
            opt_bytes(opt::ECS, &ecs(1, 32, 0, &[198, 51, 100, 9])),
            opt_bytes(opt::DNSMASQ_MAC, &[1, 2, 3, 4, 5, 6]),
        ]
        .concat();
        let e = Edns::from_parts(1232, 0, &rdata).unwrap();
        assert_eq!(
            e.client_host(),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))
        );
        assert_eq!(e.client_mac(), Some([1, 2, 3, 4, 5, 6]));
        assert_eq!(host(&[]), None);
    }
}
