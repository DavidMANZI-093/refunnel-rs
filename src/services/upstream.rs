use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use hickory_proto::{
    op::Message,
    rr::{RData, RecordType},
};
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
    request: &Message,
    raw_query: &[u8],
    domain: &str,
    cache: Arc<Cache>,
) -> Result<Vec<u8>> {
    let query_qtype = request
        .queries()
        .first()
        .and_then(|query| qtype_from_record_type(query.query_type()));

    if let Some(qtype) = query_qtype
        && let Some(cached_ip) = cache.get(domain, qtype)
    {
        trace!("Cache HIT for {} ({:?}) -> {}", domain, qtype, cached_ip);

        if let Ok(response_bytes) = DnsPacket::build_cached_response(request, cached_ip) {
            return Ok(response_bytes);
        }
    }

    trace!(
        "Cache MISS for {} - querying upstream {}",
        domain, UPSTREAM_DNS
    );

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
        Ok(Ok((size, _))) => {
            let response_bytes = buf[..size].to_vec();

            if let Ok(response_msg) = DnsPacket::parse(&response_bytes) {
                cache_upstream_response(domain, &response_msg, &cache);
            }

            Ok(response_bytes)
        }
        Ok(Err(e)) => {
            warn!("Network error receiving from upstream: {}", e);
            Err(AppError::Io(e))
        }
        Err(_) => {
            warn!("Upstream query timied out for {}", domain);
            Err(AppError::Blocklist("Upstream timeout".to_string()))
        }
    }
}

fn qtype_from_record_type(record_type: RecordType) -> Option<QType> {
    match record_type {
        RecordType::A => Some(QType::A),
        RecordType::AAAA => Some(QType::Aaaa),
        _ => None,
    }
}

fn cache_upstream_response(domain: &str, response: &Message, cache: &Arc<Cache>) {
    for record in response.answers() {
        let ttl = record.ttl() as u64;

        let (qtype, ip) = match record.data() {
            RData::A(ipv4) => (QType::A, IpAddr::V4((*ipv4).into())),
            RData::AAAA(ipv6) => (QType::Aaaa, IpAddr::V6((*ipv6).into())),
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
