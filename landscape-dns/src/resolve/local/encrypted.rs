/// Names that ask the network whether encrypted DNS may be used. A missing
/// answer makes Firefox and iCloud Private Relay fall back to plain DNS.
const PROBES: &[&str] = &["use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"];

/// Hostnames of public DoH, DoT and DoQ services, including their subdomains.
/// Their addresses are listed in `landscape-ebpf/src/bpf/lan/dns_guard.h`.
const SERVICES: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "dns.nextdns.io",
    "dns.adguard.com",
    "dns-family.adguard.com",
    "dns-unfiltered.adguard.com",
    "dns.adguard-dns.com",
    "family.adguard-dns.com",
    "unfiltered.adguard-dns.com",
    "d.adguard-dns.com",
    "doh.opendns.com",
    "dns.opendns.com",
    "doh.familyshield.opendns.com",
    "dns.umbrella.com",
    "doh.umbrella.com",
    "doh.cleanbrowsing.org",
    "dns.controld.com",
    "freedns.controld.com",
    "dns.mullvad.net",
    "doh.dns.sb",
    "dot.sb",
    "ordns.he.net",
    "doh.dns.apple.com",
    "dns.alidns.com",
    "doh.pub",
    "dot.pub",
    "dns.pub",
    "doh.360.cn",
    "dot.360.cn",
];

/// `name` is lowercase without the trailing dot.
pub(super) fn is_encrypted_dns_name(name: &str) -> bool {
    PROBES.iter().chain(SERVICES).any(|service| {
        name.strip_suffix(service).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_services_and_their_subdomains_only() {
        for name in ["dns.google", "mozilla.cloudflare-dns.com", "mask.icloud.com"] {
            assert!(is_encrypted_dns_name(name), "{name}");
        }
        for name in ["google", "www.google.com", "mydns.google", "www.icloud.com", "quad9.net"] {
            assert!(!is_encrypted_dns_name(name), "{name}");
        }
    }
}
