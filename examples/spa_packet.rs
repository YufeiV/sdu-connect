//! Build a reconstructed SPA V1/V2 packet offline.
//! Run: cargo run --example spa_packet

use sdu_connect::{build_spa_packet_with, SpaSeed, StandardSpaPacket};

fn main() {
    let seed = SpaSeed {
        spa_secret: "0123456789abcdef:0:suffix".into(),
        ..Default::default()
    };
    let mut options = StandardSpaPacket::new("device-123");
    options.timestamp = Some(1_700_000_000);
    options.nonce = Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    let packet = build_spa_packet_with(&seed, "portal.example", &options).unwrap();
    println!("{}", hex::encode(packet));
}
