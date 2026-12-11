use super::{OutgoingSegment, SendState, MAX_RTO};
use std::time::Duration;
use tokio::time::Instant;

/// Ask for a window update while queued data or a FIN is blocked by a zero window.
#[derive(Default)]
pub(super) struct PersistTimer {
    pending: Option<Probe>,
}

struct Probe {
    deadline: Instant,
    interval: Duration,
    /// Sequence number of a probe byte that has entered the send sequence space.
    byte_sequence: Option<u32>,
}

impl PersistTimer {
    /// Return the next probe deadline, or restart the normal send timer when the window opens.
    pub(super) fn update(&mut self, state: &mut SendState, now: Instant) -> Option<Instant> {
        let fin_pending =
            state.close_queued && (state.fin_seq.is_none() || state.bytes_in_flight() > 0);
        if state.snd_wnd == 0 && (!state.send_buffer.is_empty() || fin_pending) {
            // Start with the current adaptive RTO, then back off on the probe timer.
            let interval = state.rto.rto;
            return Some(
                self.pending
                    .get_or_insert(Probe {
                        deadline: now + interval,
                        interval,
                        byte_sequence: None,
                    })
                    .deadline,
            );
        }

        if self.pending.take().is_some() && state.snd_wnd > 0 {
            // The old retransmission deadline may have passed while probing.
            state.update_timers(now, true);
        }
        None
    }

    /// Send one probe and back off before asking for another window update.
    pub(super) fn next_probe(
        &mut self,
        state: &mut SendState,
        now: Instant,
    ) -> Option<OutgoingSegment> {
        let probe = self.pending.as_mut()?;
        if now < probe.deadline {
            return None;
        }
        probe.interval = (probe.interval * 2).min(MAX_RTO);
        probe.deadline = now + probe.interval;

        if let Some(&byte) = state.send_buffer.front() {
            if state.bytes_in_flight() == 0 {
                // The peer may accept this byte if the window reopened and its update was lost.
                probe.byte_sequence = Some(state.snd_una);
                state.snd_nxt = state.snd_nxt.wrapping_add(1);
            }
            if probe.byte_sequence == Some(state.snd_una) {
                return Some(OutgoingSegment {
                    sequence_number: state.snd_una,
                    payload: vec![byte],
                    fin: false,
                });
            }
        }

        // An ACK just before the window asks a reply without retransmitting
        // a segment that the regular sender may still be timing.
        Some(OutgoingSegment {
            sequence_number: state.snd_una.wrapping_sub(1),
            payload: Vec::new(),
            fin: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{sender_task, SendEvent, INITIAL_RTO};
    use super::*;
    use tokio::sync::mpsc;
    use tokio::time;

    fn ack(ack_number: u32, advertised_window: u16) -> SendEvent {
        SendEvent::AckReceived {
            sequence_number: 0,
            ack_number,
            advertised_window,
        }
    }

    async fn next_segment(receiver: &mut mpsc::Receiver<OutgoingSegment>) -> OutgoingSegment {
        time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("sender timer did not produce a segment")
            .expect("sender stopped before producing a segment")
    }

    #[tokio::test(start_paused = true)]
    async fn sender_probes_after_all_outstanding_data_has_been_acknowledged() {
        let now = Instant::now();
        let state = SendState::new(100, 1, 0, 536);
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (segment_tx, mut segment_rx) = mpsc::channel(8);
        let sender = tokio::spawn(sender_task(state, event_rx, segment_tx));

        event_tx.send(SendEvent::QueueData(b"abc".to_vec())).unwrap();
        assert_eq!(next_segment(&mut segment_rx).await.payload, b"a");
        event_tx.send(ack(102, 0)).unwrap();

        let first = next_segment(&mut segment_rx).await;
        assert_eq!(now.elapsed(), INITIAL_RTO);
        assert_eq!(first.sequence_number, 102);
        assert_eq!(first.payload, b"b");

        event_tx.send(ack(102, 0)).unwrap();
        let retry = next_segment(&mut segment_rx).await;
        assert_eq!(now.elapsed(), INITIAL_RTO * 3);
        assert_eq!(retry.sequence_number, first.sequence_number);
        assert_eq!(retry.payload, first.payload);

        // The window-opening ACK was lost. This ACK is the reply to the probe.
        event_tx.send(ack(103, 2)).unwrap();
        let resumed = next_segment(&mut segment_rx).await;
        assert_eq!(resumed.sequence_number, 103);
        assert_eq!(resumed.payload, b"c");

        drop(event_tx);
        sender.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn sender_probes_when_only_a_fin_is_queued() {
        let state = SendState::new(100, 0, 0, 536);
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (segment_tx, mut segment_rx) = mpsc::channel(8);
        let sender = tokio::spawn(sender_task(state, event_rx, segment_tx));

        event_tx.send(SendEvent::QueueFin).unwrap();
        let probe = next_segment(&mut segment_rx).await;
        assert_eq!(probe.sequence_number, 100);
        assert!(probe.payload.is_empty());
        assert!(!probe.fin);

        event_tx.send(ack(101, 1)).unwrap();
        let fin = next_segment(&mut segment_rx).await;
        assert_eq!(fin.sequence_number, 101);
        assert!(fin.fin);

        drop(event_tx);
        sender.await.unwrap().unwrap();
    }

    #[test]
    fn first_probe_uses_the_current_adaptive_rto() {
        let now = Instant::now();
        let mut state = SendState::new(100, 3, 0, 536);
        let mut persist = PersistTimer::default();
        state.queue_data(b"abcd", now);
        assert_eq!(state.next_segment(now).unwrap().payload, b"abc");

        let acked_at = now + Duration::from_secs(2);
        assert!(state.process_ack(0, 104, 0, acked_at));
        assert_eq!(
            persist.update(&mut state, acked_at),
            Some(acked_at + Duration::from_secs(6)),
        );
    }

    #[test]
    fn reopening_the_window_restarts_the_retransmission_timer() {
        let now = Instant::now();
        let mut state = SendState::new(100, 4, 0, 536);
        let mut persist = PersistTimer::default();
        state.queue_data(b"abcd", now);
        state.next_segment(now).unwrap();
        assert!(state.process_ack(0, 101, 0, now));

        let deadline = persist.update(&mut state, now).unwrap();
        let probe = persist.next_probe(&mut state, deadline).unwrap();
        assert_eq!(probe.sequence_number, 100);
        assert!(probe.payload.is_empty());
        assert_eq!(state.bytes_in_flight(), 4);

        let reopened_at = now + Duration::from_secs(301);
        assert!(state.process_ack(0, 101, 4, reopened_at));
        assert_eq!(persist.update(&mut state, reopened_at), None);

        let deadline = state.deadline().unwrap();
        assert!(deadline > reopened_at);
        let retry = state.retransmission(deadline).unwrap().unwrap();
        assert_eq!(retry.sequence_number, 101);
        assert_eq!(retry.payload, b"abcd");
    }
}
