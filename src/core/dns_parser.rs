use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use simple_dns::{CLASS, Packet, PacketFlag, QTYPE, ResourceRecord, TYPE, rdata::RData};

use crate::{
    debug, trace,
    utils::{AppError, Result},
};

pub struct DnsPacket;

impl DnsPacket {
    pub fn parse(buf: &[u8]) -> Result<Packet<'_>> {
        Packet::parse(buf).map_err(AppError::Dns)
    }

    pub fn extract_domain(msg: &Packet<'_>) -> Option<String> {
        let query = msg.questions.first()?;
        let name = query.qname.to_string();

        Some(name.trim_end_matches('.').to_lowercase())
    }

    pub fn build_sinkhole(request: &Packet<'_>) -> Result<Vec<u8>> {
        trace!("Building sinkhole response for query ID: {}", request.id());

        let mut response = Packet::new_reply(request.id());

        // Echo the question section and the relevant query flags.
        response.questions = request.questions.clone();
        *response.opcode_mut() = request.opcode();

        if request.has_flags(PacketFlag::RECURSION_DESIRED) {
            response.set_flags(PacketFlag::RECURSION_DESIRED);
        }
        response.set_flags(PacketFlag::RECURSION_AVAILABLE);

        for query in &request.questions {
            match query.qtype {
                QTYPE::TYPE(TYPE::A) => {
                    response.answers.push(ResourceRecord::new(
                        query.qname.clone(),
                        CLASS::IN,
                        300,
                        RData::A(Ipv4Addr::UNSPECIFIED.into()),
                    ));
                }
                QTYPE::TYPE(TYPE::AAAA) => {
                    response.answers.push(ResourceRecord::new(
                        query.qname.clone(),
                        CLASS::IN,
                        300,
                        RData::AAAA(Ipv6Addr::UNSPECIFIED.into()),
                    ));
                }
                _ => {
                    debug!("Unhandled query type for blocked domain: {:?}", query.qtype);
                }
            }
        }

        response.build_bytes_vec().map_err(AppError::Dns)
    }

    pub fn build_cached_response(request: &Packet<'_>, ip: IpAddr) -> Result<Vec<u8>> {
        trace!("Building cached response for query ID: {}", request.id());

        let mut response = Packet::new_reply(request.id());

        // Echo the question section and the relevant query flags.
        response.questions = request.questions.clone();
        *response.opcode_mut() = request.opcode();

        if request.has_flags(PacketFlag::RECURSION_DESIRED) {
            response.set_flags(PacketFlag::RECURSION_DESIRED);
        }
        response.set_flags(PacketFlag::RECURSION_AVAILABLE);

        for query in &request.questions {
            match (query.qtype, ip) {
                (QTYPE::TYPE(TYPE::A), IpAddr::V4(ipv4)) => {
                    response.answers.push(ResourceRecord::new(
                        query.qname.clone(),
                        CLASS::IN,
                        60,
                        RData::A(ipv4.into()),
                    ));
                }
                (QTYPE::TYPE(TYPE::AAAA), IpAddr::V6(ipv6)) => {
                    response.answers.push(ResourceRecord::new(
                        query.qname.clone(),
                        CLASS::IN,
                        60,
                        RData::AAAA(ipv6.into()),
                    ));
                }
                _ => {
                    debug!("Cache type mismatch for: {:?}", query.qtype);
                }
            }
        }

        response.build_bytes_vec().map_err(AppError::Dns)
    }
}
