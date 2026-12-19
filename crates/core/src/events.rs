//! Event bus: every change that other pages or other browser windows must show at once (marks, timeline
//! entries, shared view state, analysis progress, the detections index becoming ready) is published here;
//! the web server streams it to every connected window.

use parking_lot::Mutex;
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub type Publish = Arc<dyn Fn(Value) + Send + Sync>;

#[derive(Default)]
pub struct EventBus {
    subs: Mutex<Vec<crossbeam_channel::Sender<String>>>,
    seq: AtomicU64,
}

impl EventBus {
    /// Send an event to every subscriber (subscribers that went away are dropped). Each event gets a
    /// sequence number so a window can tell whether it missed one.
    pub fn publish(&self, mut v: Value) {
        let n = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(o) = v.as_object_mut() {
            o.insert("seq".into(), Value::from(n));
        }
        let s = v.to_string();
        self.subs.lock().retain(|tx| tx.send(s.clone()).is_ok());
    }
    pub fn subscribe(&self) -> crossbeam_channel::Receiver<String> {
        let (tx, rx) = crossbeam_channel::unbounded();
        self.subs.lock().push(tx);
        rx
    }
    pub fn subscribers(&self) -> usize {
        self.subs.lock().len()
    }
    pub fn seq(&self) -> u64 {
        self.seq.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn publish_reaches_live_subscribers_only() {
        let b = EventBus::default();
        let r1 = b.subscribe();
        let r2 = b.subscribe();
        drop(r2);
        b.publish(serde_json::json!({"type": "x"}));
        assert_eq!(b.subscribers(), 1);
        let got: Value = serde_json::from_str(&r1.try_recv().unwrap()).unwrap();
        assert_eq!(got["type"], "x");
        assert_eq!(got["seq"], 1);
    }
}
