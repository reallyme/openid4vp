// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::net::{IpAddr, Ipv4Addr};

use super::{validate_connected_peer, validate_resolved_ips, RequestUriNetworkPolicy};
use crate::HttpAdapterErrorReason;

#[kani::proof]
#[kani::unwind(6)]
fn request_uri_requires_approved_dns_answers_and_exact_connected_peer() {
    let addresses = [
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    ];
    let answers: [u8; 3] = kani::any();
    let answer_count = usize::from(kani::any::<u8>());
    let peer = kani::any::<u8>();
    kani::assume(answer_count <= answers.len() && usize::from(peer) < addresses.len());
    kani::assume(
        answers
            .iter()
            .all(|answer| usize::from(*answer) < addresses.len()),
    );
    let loopback_only: bool = kani::any();
    let policy = if loopback_only {
        RequestUriNetworkPolicy::LoopbackOnly
    } else {
        RequestUriNetworkPolicy::PublicOnly
    };
    let approved = answers.map(|answer| addresses[usize::from(answer)]);
    let peer_address = addresses[usize::from(peer)];

    let allowed = |id: u8| if loopback_only { id == 2 } else { id <= 1 };
    let active_answers = &answers[..answer_count];
    let actual = validate_resolved_ips(&approved[..answer_count], policy);
    let dns_allowed = !active_answers.is_empty() && active_answers.iter().copied().all(allowed);
    assert_eq!(actual.is_ok(), dns_allowed);

    let result = actual
        .and_then(|()| validate_connected_peer(peer_address, &approved[..answer_count], policy));
    let expected = if dns_allowed && active_answers.contains(&peer) {
        Ok(())
    } else {
        Err(HttpAdapterErrorReason::UnsafeRequestUri)
    };
    assert_eq!(result.map_err(crate::HttpAdapterError::reason), expected);

    kani::cover!(!loopback_only && result.is_ok());
    kani::cover!(loopback_only && result.is_ok());
    kani::cover!(
        dns_allowed && allowed(peer) && !active_answers.contains(&peer) && result.is_err()
    );
    kani::cover!(
        !loopback_only
            && active_answers.contains(&0)
            && active_answers.contains(&3)
            && result.is_err()
    );
}
