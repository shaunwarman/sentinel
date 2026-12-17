//! DNS blocklist lookups for the fleet's sending IPs.
//!
//! An A record in 127.0.0.0/8 means listed, except 127.255.255.0/24, which
//! Spamhaus uses for "query refused" (e.g. asked through a public resolver):
//! that is reported as a check error, never as a clean result.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use hickory_resolver::config::{NameServerConfig, NameServerConfigGroup, ResolverConfig};
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::proto::xfer::Protocol;
use hickory_resolver::TokioResolver;

#[derive(Debug, Clone, PartialEq)]
pub enum Listing {
    Clean,
    Listed(Vec<Ipv4Addr>),
}

/// `203.0.113.10` + `zen.spamhaus.org` -> `10.113.0.203.zen.spamhaus.org.`
pub fn query_name(ip: IpAddr, list: &str) -> String {
    let rev = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => v6
            .octets()
            .iter()
            .rev()
            .flat_map(|b| [b & 0x0f, b >> 4])
            .map(|n| format!("{n:x}"))
            .collect::<Vec<_>>()
            .join("."),
    };
    format!("{rev}.{}.", list.trim_end_matches('.'))
}

pub fn interpret(answers: &[Ipv4Addr]) -> Result<Listing, String> {
    if let Some(a) = answers.iter().find(|a| a.octets()[..3] == [127, 255, 255]) {
        return Err(format!(
            "list refused the query (answer {a}); use a local resolver or a DQS key"
        ));
    }
    let listed: Vec<Ipv4Addr> = answers
        .iter()
        .copied()
        .filter(|a| a.octets()[0] == 127)
        .collect();
    Ok(if listed.is_empty() {
        Listing::Clean
    } else {
        Listing::Listed(listed)
    })
}

pub fn resolver(nameservers: &[String]) -> Result<TokioResolver, String> {
    if nameservers.is_empty() {
        let mut b = TokioResolver::builder_tokio().map_err(|e| e.to_string())?;
        b.options_mut().cache_size = 0;
        return Ok(b.build());
    }
    let mut group = NameServerConfigGroup::new();
    for ns in nameservers {
        let addr: SocketAddr = ns
            .parse()
            .or_else(|_| ns.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
            .map_err(|_| format!("bad nameserver {ns:?}"))?;
        group.push(NameServerConfig::new(addr, Protocol::Udp));
    }
    let cfg = ResolverConfig::from_parts(None, vec![], group);
    let mut b = TokioResolver::builder_with_config(cfg, TokioConnectionProvider::default());
    b.options_mut().cache_size = 0;
    Ok(b.build())
}

pub async fn lookup(r: &TokioResolver, ip: IpAddr, list: &str) -> Result<Listing, String> {
    match r.ipv4_lookup(query_name(ip, list)).await {
        Ok(l) => interpret(&l.iter().map(|a| a.0).collect::<Vec<_>>()),
        Err(e) if e.is_nx_domain() || e.is_no_records_found() => Ok(Listing::Clean),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            query_name("203.0.113.10".parse().unwrap(), "zen.spamhaus.org"),
            "10.113.0.203.zen.spamhaus.org."
        );
        let v6 = query_name("2001:db8::10".parse().unwrap(), "list.example.");
        assert!(v6.starts_with("0.1.0.0.0.0.0.0."), "{v6}");
        assert!(v6.ends_with(".8.b.d.0.1.0.0.2.list.example."), "{v6}");
        assert_eq!(v6.matches('.').count(), 32 + 2);
    }

    #[test]
    fn answers() {
        assert_eq!(interpret(&[]).unwrap(), Listing::Clean);
        assert_eq!(
            interpret(&["127.0.0.2".parse().unwrap()]).unwrap(),
            Listing::Listed(vec!["127.0.0.2".parse().unwrap()])
        );
        assert!(interpret(&["127.255.255.254".parse().unwrap()]).is_err());
    }
}
