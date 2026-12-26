use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
    time::Instant,
};
use virtmirror_common::GuestRecord;

type Counters = [Option<u64>; 5];
type Samples = HashMap<String, (Instant, Counters)>;

pub fn rates(guests: &mut [GuestRecord]) {
    static LAST: OnceLock<Mutex<Samples>> = OnceLock::new();
    let mut last = LAST.get_or_init(Default::default).lock().unwrap();
    let mut next = Samples::new();
    let now = Instant::now();
    for g in guests {
        let u = &mut g.usage;
        let counters = [u.cpu_ns, g.rx_bytes, g.tx_bytes, u.packets[0], u.packets[1]];
        let key = format!(
            "{}:{}:{}",
            g.id,
            u.init_pid.unwrap_or_default(),
            g.raw_config_hash
        );
        if let Some((time, old)) = last.get(&key) {
            let elapsed = now.duration_since(*time).as_secs_f64();
            if (1.0..=900.0).contains(&elapsed) {
                let rate = |i: usize, scale: f64| -> Option<f64> {
                    let delta = counters[i]?.checked_sub(old[i]?)?;
                    Some((delta as f64 * scale / elapsed * 100.0).round() / 100.0)
                };
                u.cpu_percent = rate(0, 1e-7);
                u.rx_mbps = rate(1, 8e-6);
                u.tx_mbps = rate(2, 8e-6);
                u.rx_pps = rate(3, 1.0);
                u.tx_pps = rate(4, 1.0);
            }
        }
        next.insert(key, (now, counters));
    }
    *last = next;
}
