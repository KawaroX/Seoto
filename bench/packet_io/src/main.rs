//! Exercise the actual lwIP channel, pbuf chain and IP output hook without
//! creating an interface or taking over the machine's routes.
use std::{env, net::SocketAddr, time::Instant};

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let args: Vec<usize> = env::args().skip(1).map(|s| s.parse().unwrap()).collect();
    let [mtu, n, batch, rounds] = args[..] else {
        panic!("expected mtu, payload, batch and rounds")
    };
    assert!((1280..=9000).contains(&mtu) && (8..=mtu - 28).contains(&n));
    assert!((1..=64).contains(&batch) && rounds > 0);
    let (stack, _listener, udp) = lwip::NetStack::with_mtu(mtu as u16).unwrap();
    let (_input, mut output) = stack.into_packet_io().unwrap();
    let (tx, _rx) = udp.split();
    let server: SocketAddr = "203.0.113.7:53".parse().unwrap();
    let client: SocketAddr = "198.18.0.7:50100".parse().unwrap();
    let mut payload = vec![0xa5; n];
    let mut start = Instant::now();
    let warmup = 128;
    for r in 0..rounds + warmup {
        if r == warmup {
            start = Instant::now()
        }
        for i in 0..batch {
            payload[..8].copy_from_slice(&((r * batch + i) as u64).to_be_bytes());
            tx.send_to(&payload, &server, &client).unwrap();
        }
        for i in 0..batch {
            let frame = output.recv().await.unwrap();
            assert_eq!(frame.len(), n + 28);
            assert_eq!(&frame[12..20], &[203, 0, 113, 7, 198, 18, 0, 7]);
            assert_eq!(&frame[28..36], &((r * batch + i) as u64).to_be_bytes());
            assert_eq!(&frame[36..], &payload[8..]);
        }
    }
    println!(
        "{}",
        start.elapsed().as_nanos() as f64 / (batch * rounds) as f64
    );
}
