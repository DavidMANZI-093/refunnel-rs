use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use simple_dns::{Packet, QTYPE, TYPE, rdata::RData};
use tokio::{net::UdpSocket, time::timeout};

use crate::{
    core::{
        DnsPacket,
        cache::{Cache, QType},
    },
    debug, trace,
    utils::{AppError, Result},
    warn,
};

const UPSTREAM_DNS: &str = "1.1.1.1:53"; // Cloudflare's primary DNS
const TIMEOUT_SECS: u64 = 2;

pub async fn resolve(
    request: &Packet<'_>,
    raw_query: &[u8],
    domain: &str,
    cache: Arc<Cache>,
) -> Result<Vec<u8>> {
    let query_qtype = request
        .questions
        .first()
        .and_then(|query| cache_qtype(query.qtype));

    if let Some(qtype) = query_qtype
        && let Some((cached_ip, ttl)) = cache.get(domain, qtype)
    {
        trace!(
            "Cache HIT for {} ({:?}) -> {} (ttl {}s)",
            domain, qtype, cached_ip, ttl
        );

        if let Ok(response_bytes) = DnsPacket::build_cached_response(request, cached_ip, ttl) {
            return Ok(response_bytes);
        }
    }

    trace!(
        "Cache MISS for {} - querying upstream {}",
        domain, UPSTREAM_DNS
    );

    let response_bytes = exchange_upstream(raw_query).await?;

    if let Ok(response_msg) = DnsPacket::parse(&response_bytes) {
        cache_upstream_response(domain, &response_msg, &cache);
    }

    Ok(response_bytes)
}

pub async fn forward_raw(raw_query: &[u8]) -> Result<Vec<u8>> {
    exchange_upstream(raw_query).await
}

async fn exchange_upstream(raw_query: &[u8]) -> Result<Vec<u8>> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    let upstream_addr: SocketAddr = UPSTREAM_DNS.parse().expect("Invalid upstream IP");

    socket.send_to(raw_query, upstream_addr).await?;

    let mut buf = [0u8; 4096];

    let result = timeout(
        Duration::from_secs(TIMEOUT_SECS),
        socket.recv_from(&mut buf),
    )
    .await;

    match result {
        Ok(Ok((size, _))) => Ok(buf[..size].to_vec()),
        Ok(Err(e)) => {
            warn!("Network error receiving from upstream: {}", e);
            Err(AppError::Io(e))
        }
        Err(_) => {
            warn!("Upstream query timed out");
            Err(AppError::Blocklist("Upstream timeout".to_string()))
        }
    }
}

fn cache_qtype(qtype: QTYPE) -> Option<QType> {
    match qtype {
        QTYPE::TYPE(TYPE::A) => Some(QType::A),
        QTYPE::TYPE(TYPE::AAAA) => Some(QType::Aaaa),
        _ => None,
    }
}

fn cache_upstream_response(domain: &str, response: &Packet<'_>, cache: &Arc<Cache>) {
    for record in &response.answers {
        let ttl = record.ttl as u64;

        let (qtype, ip) = match &record.rdata {
            RData::A(ipv4) => (QType::A, IpAddr::V4(Ipv4Addr::from(ipv4.address))),
            RData::AAAA(ipv6) => (QType::Aaaa, IpAddr::V6(Ipv6Addr::from(ipv6.address))),
            _ => continue,
        };

        debug!(
            "Caching {} ({:?}) -> {} for {} seconds",
            domain, qtype, ip, ttl
        );
        cache.insert(domain.to_string(), qtype, ip, ttl);

        // break after first valid IP.
        // round-robin DNS might return multiple
        break;
    }
}
