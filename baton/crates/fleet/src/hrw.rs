use baton_ticket::Domain;

use crate::{Fleet, Region, Server};

/// The rendezvous weight of `server` for `group`: the first 8 bytes (little-endian) of a BLAKE3
/// hash with the derived key `<domain> fleet rendezvous v1`, over the group id's length, the group id and the server id.
/// Deterministic on every platform and independent of every other server.
pub fn score(domain: &Domain, group: &[u8], server: &str) -> u64 {
    let mut h = blake3::Hasher::new_derive_key(&domain.derive_context("fleet rendezvous"));
    h.update(&(group.len() as u64).to_le_bytes());
    h.update(group);
    h.update(server.as_bytes());
    let out = h.finalize();
    u64::from_le_bytes(out.as_bytes()[..8].try_into().expect("8 bytes"))
}

/// The healthy servers of `servers` in the order `group` should try them: highest [`score`]
/// first, ties broken by the smaller id. The order does not depend on the order of `servers`, and
/// removing a server never reorders the others.
pub fn rank<'a>(domain: &Domain, group: &[u8], servers: &'a [Server]) -> Vec<&'a Server> {
    let mut healthy: Vec<(u64, &Server)> = servers
        .iter()
        .filter(|s| s.healthy)
        .map(|s| (score(domain, group, &s.id), s))
        .collect();
    healthy.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
    healthy.into_iter().map(|(_, s)| s).collect()
}

/// The server `group` uses in `region`: the first of [`rank`], `None` when no server is healthy.
pub fn preferred<'a>(domain: &Domain, group: &[u8], region: &'a Region) -> Option<&'a Server> {
    rank(domain, group, &region.servers).into_iter().next()
}

/// The regions a client should try, given its measured round trips `(region id, milliseconds)`:
/// regions with at least one healthy server and a measurement, by ascending latency then id,
/// followed by the other regions with a healthy server, by id. Regions with no healthy server are
/// left out; a measurement for an unknown region is ignored, and of several measurements for one
/// region the lowest counts.
pub fn order_regions<'a>(fleet: &'a Fleet, latencies: &[(&str, u32)]) -> Vec<&'a Region> {
    let mut measured: Vec<(u32, &Region)> = Vec::new();
    let mut rest: Vec<&Region> = Vec::new();
    for r in fleet
        .regions
        .iter()
        .filter(|r| r.healthy().next().is_some())
    {
        match latencies
            .iter()
            .filter(|(id, _)| *id == r.id)
            .map(|(_, ms)| *ms)
            .min()
        {
            Some(ms) => measured.push((ms, r)),
            None => rest.push(r),
        }
    }
    measured.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id.cmp(&b.1.id)));
    rest.sort_by(|a, b| a.id.cmp(&b.id));
    measured.into_iter().map(|(_, r)| r).chain(rest).collect()
}

/// Every healthy server `group` may use, in the order to try them: the regions of
/// [`order_regions`], and inside each its servers in [`rank`] order. The first entry is where the
/// group lives; the next ones are its failover order, the same on every device that measured the
/// same latencies.
pub fn route<'a>(
    domain: &Domain,
    fleet: &'a Fleet,
    group: &[u8],
    latencies: &[(&str, u32)],
) -> Vec<(&'a Region, &'a Server)> {
    order_regions(fleet, latencies)
        .into_iter()
        .flat_map(|r| {
            rank(domain, group, &r.servers)
                .into_iter()
                .map(move |s| (r, s))
        })
        .collect()
}
