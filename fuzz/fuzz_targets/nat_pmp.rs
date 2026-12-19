//! RFC 6886 NAT-PMP mapping response (`decode_nat_pmp_response`): a UDP datagram any host on
//! the LAN can send to the node. Byte 0 selects TCP/UDP.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pipe_bittorrent::nat::decode_nat_pmp_response;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, pkt)) = data.split_first() else {
        return;
    };
    if let Ok((port, lease)) = decode_nat_pmp_response(pkt, sel & 1 == 1) {
        assert!(pkt.len() >= 16);
        assert_eq!(port, u16::from_be_bytes([pkt[10], pkt[11]]));
        assert_eq!(
            lease,
            u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]])
        );
    }
});
