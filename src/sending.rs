mod persist;

use std::collections::VecDeque;
use std::io;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{self, Instant};

pub const INITIAL_RTO: Duration = Duration::from_secs(1);
const MIN_RTO: Duration = Duration::from_secs(1);
const MAX_RTO: Duration = Duration::from_secs(60);
const CLOCK_GRANULARITY: Duration = Duration::from_millis(1);

/// Estimates the retransmission timeout using measured round-trip times.
struct RtoEstimator {
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
}

impl RtoEstimator {
    fn new() -> Self {
        Self {
            srtt: None,
            rttvar: Duration::ZERO,
            rto: INITIAL_RTO,
        }
    }

    /// Updates the timeout using an unambiguous RTT measurement.
    fn update(&mut self, sample: Duration) {
        match self.srtt {
            Some(srtt) => {
                let error = if srtt >= sample {
                    srtt - sample
                } else {
                    sample - srtt
                };

                self.rttvar = self.rttvar.mul_f64(0.75) + error.mul_f64(0.25);

                self.srtt = Some(srtt.mul_f64(0.875) + sample.mul_f64(0.125));
            }
            None => {
                self.srtt = Some(sample);
                self.rttvar = sample / 2;
            }
        }

        self.rto =
            (self.srtt.unwrap() + CLOCK_GRANULARITY.max(self.rttvar * 4)).clamp(MIN_RTO, MAX_RTO);
    }

    /// Applies exponential backoff after a retransmission.
    fn backoff(&mut self) {
        self.rto = (self.rto * 2).min(MAX_RTO);
    }
}

/// Tracks a segment until its sequence range is acknowledged.
struct RttSample {
    end_seq: u32,
    sent_at: Instant,
}
#[derive(Debug, Clone)]
pub struct OutgoingSegment {
    pub sequence_number: u32,
    pub payload: Vec<u8>,
    pub fin: bool,
}

/// Application data and close requests share a queue with the ACKs from the listener.
#[derive(Debug)]
pub enum SendEvent {
    QueueData(Vec<u8>),
    QueueFin,
    AckReceived {
        sequence_number: u32,
        ack_number: u32,
        advertised_window: u16,
    },
}

const UNACKNOWLEDGED_TIMEOUT: Duration = Duration::from_secs(300);

struct FlightTimer {
    retry_at: Instant,
    expires_at: Instant,
}

/// Track the send window and all bytes still waiting to be sent or acknowledged.
pub struct SendState {
    // SND.UNA is the first unacknowledged sequence. SND.NXT is the next one to send.
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: u16,
    window_seq: u32,
    window_ack: u32,
    mss: usize,
    // The front holds the oldest unacknowledged byte, followed by any unsent bytes.
    send_buffer: VecDeque<u8>,
    close_queued: bool,
    fin_seq: Option<u32>,
    flight: Option<FlightTimer>,
    rto: RtoEstimator,
    rtt_sample: Option<RttSample>,
    rtt_blocked_until: Option<u32>,
}

impl SendState {
    /// Start one sequence number past our SYN, with the peer's window and MSS.
    pub fn new(server_isn: u32, window: u16, window_seq: u32, mss: u16) -> Self {
        let next_seq = server_isn.wrapping_add(1);
        Self {
            snd_una: next_seq,
            snd_nxt: next_seq,
            snd_wnd: window,
            window_seq,
            window_ack: next_seq,
            mss: usize::from(mss),
            send_buffer: VecDeque::new(),
            close_queued: false,
            fin_seq: None,
            flight: None,
            rto: RtoEstimator::new(),
            rtt_sample: None,
            rtt_blocked_until: None,
        }
    }

    pub fn queue_data(&mut self, data: &[u8], now: Instant) {
        if !self.close_queued {
            self.send_buffer.extend(data.iter().copied());
            self.update_timers(now, false);
        }
    }

    /// The FIN follows the last queued byte, even if that byte still needs a window update.
    pub fn queue_close(&mut self, now: Instant) {
        self.close_queued = true;
        self.update_timers(now, false);
    }

    fn bytes_in_flight(&self) -> usize {
        self.snd_nxt.wrapping_sub(self.snd_una) as usize
    }

    #[cfg(test)]
    fn buffered_bytes(&self) -> usize {
        self.send_buffer.len()
    }

    fn available_window(&self) -> usize {
        usize::from(self.snd_wnd).saturating_sub(self.bytes_in_flight())
    }

    pub fn can_send(&self) -> bool {
        self.available_window() > 0
            && (self.send_buffer.len() > self.bytes_in_flight()
                || (self.close_queued && self.fin_seq.is_none()))
    }

    /// Assign sequence numbers only as the peer's window allows.
    pub fn next_segment(&mut self, now: Instant) -> Option<OutgoingSegment> {
        if !self.can_send() {
            return None;
        }

        let sent = self.bytes_in_flight();
        let count = (self.send_buffer.len() - sent)
            .min(self.available_window())
            .min(self.mss);
        let segment = OutgoingSegment {
            sequence_number: self.snd_nxt,
            fin: count == 0,
            payload: self
                .send_buffer
                .range(sent..sent + count)
                .copied()
                .collect(),
        };
        if segment.fin {
            self.fin_seq = Some(segment.sequence_number);
        }
        self.snd_nxt = self
            .snd_nxt
            .wrapping_add(count as u32 + u32::from(segment.fin));

        // Measure one outstanding segment at a time.
        if self.rtt_sample.is_none() && self.rtt_blocked_until.is_none() {
            self.rtt_sample = Some(RttSample {
                end_seq: self.snd_nxt,
                sent_at: now,
            });
        }

        self.update_timers(now, false);
        Some(segment)
    }

    /// Apply a cumulative ACK to the bytes and FIN it covers.
    pub fn process_ack(&mut self, seq: u32, ack: u32, window: u16, now: Instant) -> bool {
        if sequence_before(ack, self.snd_una) {
            return false;
        }

        let advanced = ack.wrapping_sub(self.snd_una) as usize;
        if advanced > self.bytes_in_flight() {
            return false;
        }

        // An older segment must not overwrite a newer window advertisement.
        if sequence_before(self.window_seq, seq)
            || (seq == self.window_seq && !sequence_before(ack, self.window_ack))
        {
            self.snd_wnd = window;
            self.window_seq = seq;
            self.window_ack = ack;
        }
        // Only measure RTT when an ACK covers a segment
        // that has not been retransmitted.
        if advanced > 0 {
            if let Some(sample) = &self.rtt_sample {
                if !sequence_before(ack, sample.end_seq) {
                    self.rto
                        .update(now.saturating_duration_since(sample.sent_at));
                    self.rtt_sample = None;
                }
            }

            if let Some(end_seq) = self.rtt_blocked_until {
                if !sequence_before(ack, end_seq) {
                    self.rtt_blocked_until = None;
                }
            }
        }
        let data_acked = advanced.min(self.send_buffer.len());
        self.send_buffer.drain(..data_acked);
        self.snd_una = ack;
        self.update_timers(now, advanced > 0);

        if advanced > data_acked {
            self.send_buffer = VecDeque::new();
        }
        true
    }

    /// Maintain the retransmission timer for outstanding data.
    /// Restart it only when an ACK advances or a new flight begins.
    fn update_timers(&mut self, now: Instant, advanced: bool) {
        if self.bytes_in_flight() == 0 {
            self.flight = None;
        } else if advanced || self.flight.is_none() {
            self.flight = Some(FlightTimer {
                retry_at: now + self.rto.rto,
                expires_at: now + UNACKNOWLEDGED_TIMEOUT,
            });
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.flight
            .as_ref()
            .map(|timer| timer.retry_at.min(timer.expires_at))
    }

    /// Retransmit the oldest outstanding sequence number.
    pub fn retransmission(&mut self, now: Instant) -> io::Result<Option<OutgoingSegment>> {
        let Some(flight) = &mut self.flight else {
            return Ok(None);
        };
        if now >= flight.expires_at {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP acknowledgment timed out",
            ));
        }
        if now < flight.retry_at {
            return Ok(None);
        }
        // ACKs covering retransmitted data
        // cannot provide an unambiguous RTT measurement.
        self.rtt_sample = None;
        self.rtt_blocked_until = Some(self.snd_nxt);

        // Exponential backoff gives slow or lossy links
        // more time to acknowledge outstanding data.
        self.rto.backoff();
        flight.retry_at = now + self.rto.rto;

        let count = self
            .bytes_in_flight()
            .min(self.send_buffer.len())
            .min(self.mss);
        Ok(Some(OutgoingSegment {
            sequence_number: self.snd_una,
            fin: self.fin_seq == Some(self.snd_una),
            payload: self.send_buffer.range(..count).copied().collect(),
        }))
    }
}

/// Compare sequence numbers across the 32-bit wrap point.
fn sequence_before(left: u32, right: u32) -> bool {
    (left.wrapping_sub(right) as i32) < 0
}

/// Turn queued application bytes into segments and retry them until the peer ACKs them.
pub async fn sender_task(
    mut state: SendState,
    mut event_rx: mpsc::UnboundedReceiver<SendEvent>,
    segment_tx: mpsc::Sender<OutgoingSegment>,
) -> io::Result<()> {
    let mut persist = persist::PersistTimer::default();
    loop {
        let probe_at = persist.update(&mut state, Instant::now());
        tokio::select! {
            _ = wait_until(probe_at) => {
                if let Some(segment) = persist.next_probe(&mut state, Instant::now()) {
                    if segment_tx.send(segment).await.is_err() {
                        break;
                    }
                }
            }
            event = event_rx.recv() => {
                let now = Instant::now();
                match event {
                    Some(SendEvent::QueueData(data)) => state.queue_data(&data, now),
                    Some(SendEvent::QueueFin) => state.queue_close(now),
                    Some(SendEvent::AckReceived { sequence_number, ack_number, advertised_window }) => {
                        state.process_ack(sequence_number, ack_number, advertised_window, now);
                    }
                    None => break,
                }
            }
            permit = segment_tx.reserve(), if state.can_send() => {
                let Ok(permit) = permit else { break };
                if let Some(segment) = state.next_segment(Instant::now()) {
                    permit.send(segment);
                }
            }
            _ = wait_until(state.deadline()), if probe_at.is_none() => {
                if let Some(segment) = state.retransmission(Instant::now())? {
                    if segment_tx.send(segment).await.is_err() {
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

async fn wait_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_respect_window() {
        let now = Instant::now();
        let mut state = SendState::new(1000, 1500, 0, 1000);
        state.queue_data(&vec![42; 3000], now);
        let first = state.next_segment(now).unwrap();
        let second = state.next_segment(now).unwrap();
        assert_eq!((first.sequence_number, first.payload.len()), (1001, 1000));
        assert_eq!((second.sequence_number, second.payload.len()), (2001, 500));
        assert!(state.next_segment(now).is_none());
        assert_eq!(state.bytes_in_flight(), 1500);
    }

    #[test]
    fn ack_frees_bytes_and_opens_window() {
        let now = Instant::now();
        let mut state = SendState::new(1000, 1000, 0, 1000);
        state.queue_data(&vec![7; 2000], now);
        state.next_segment(now).unwrap();
        assert!(state.process_ack(0, 1501, 1000, now));
        assert_eq!(state.buffered_bytes(), 1500);
        let next = state.next_segment(now).unwrap();
        assert_eq!(next.sequence_number, 2001);
        assert_eq!(next.payload.len(), 500);
        assert!(!state.process_ack(0, 5000, 1000, now));
    }

    #[test]
    fn retransmits_oldest_unacked_bytes() {
        let now = Instant::now();
        let mut state = SendState::new(100, 1000, 0, 1000);
        state.queue_data(&[1, 2, 3], now);
        state.next_segment(now).unwrap();
        let retry = state
            .retransmission(state.deadline().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(retry.sequence_number, 101);
        assert_eq!(retry.payload, vec![1, 2, 3]);
        assert_eq!(state.snd_nxt, 104);
    }

    #[test]
    fn sequence_numbers_wrap() {
        let now = Instant::now();
        let mut state = SendState::new(u32::MAX - 1, 1000, 0, 1000);
        state.queue_data(&[1, 2, 3], now);
        let segment = state.next_segment(now).unwrap();
        assert_eq!(segment.sequence_number, u32::MAX);
        assert_eq!(state.snd_nxt, 2);
        assert!(state.process_ack(0, 2, 1000, now));
        assert_eq!(state.buffered_bytes(), 0);
    }

    #[tokio::test]
    async fn sender_uses_channels() {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (segment_tx, mut segment_rx) = mpsc::channel(10);
        let handle = tokio::spawn(sender_task(
            SendState::new(100, 1000, 0, 1000),
            event_rx,
            segment_tx,
        ));
        event_tx.send(SendEvent::QueueData(vec![1, 2, 3])).unwrap();
        let segment = segment_rx.recv().await.unwrap();
        assert_eq!(segment.sequence_number, 101);
        assert_eq!(segment.payload, vec![1, 2, 3]);
        drop(event_tx);
        handle.await.unwrap().unwrap();
    }
    #[test]
    fn large_message_respects_sliding_window() {
        let now = Instant::now();
        let mut state = SendState::new(1000, 2000, 0, 1000);

        let original: Vec<u8> = (0..100_000).map(|i| (i % 256) as u8).collect();

        state.queue_data(&original, now);

        let mut received = Vec::new();
        let mut expected_seq = 1001u32;

        while received.len() < original.len() {
            let segment = state
                .next_segment(now)
                .expect("Sender stopped before sending all data");

            assert_eq!(segment.sequence_number, expected_seq);
            assert!(state.bytes_in_flight() <= 2000);

            expected_seq = expected_seq.wrapping_add(segment.payload.len() as u32);
            received.extend_from_slice(&segment.payload);

            assert!(state.process_ack(0, expected_seq, 2000, now));
        }

        assert_eq!(received, original);
        assert_eq!(state.buffered_bytes(), 0);
        assert_eq!(state.bytes_in_flight(), 0);
    }
    #[test]
    fn zero_window_stops_and_resumes_sending() {
        let now = Instant::now();
        let mut state = SendState::new(1000, 1000, 0, 1000);

        state.queue_data(&vec![42; 3000], now);

        let first = state.next_segment(now).unwrap();
        assert_eq!(first.sequence_number, 1001);
        assert_eq!(first.payload.len(), 1000);
        assert_eq!(state.bytes_in_flight(), 1000);

        assert!(state.process_ack(0, 2001, 0, now));

        assert_eq!(state.available_window(), 0);
        assert!(state.next_segment(now).is_none());
        assert_eq!(state.buffered_bytes(), 2000);

        assert!(state.process_ack(0, 2001, 1000, now));

        let second = state.next_segment(now).unwrap();
        assert_eq!(second.sequence_number, 2001);
        assert_eq!(second.payload.len(), 1000);
        assert_eq!(state.bytes_in_flight(), 1000);

        assert!(state.process_ack(0, 3001, 1000, now));

        let third = state.next_segment(now).unwrap();
        assert_eq!(third.sequence_number, 3001);
        assert_eq!(third.payload.len(), 1000);

        assert!(state.process_ack(0, 4001, 1000, now));
        assert_eq!(state.buffered_bytes(), 0);
        assert_eq!(state.bytes_in_flight(), 0);
    }
    #[test]
    fn lost_segment_is_retransmitted_and_acknowledged() {
        let now = Instant::now();
        let mut state = SendState::new(1000, 1000, 0, 1000);

        let data = b"ImportantTCPData";
        state.queue_data(data, now);

        let first = state.next_segment(now).unwrap();
        assert_eq!(first.sequence_number, 1001);
        assert_eq!(first.payload, data);

        let retry = state
            .retransmission(state.deadline().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(retry.sequence_number, first.sequence_number);
        assert_eq!(retry.payload, first.payload);

        assert_eq!(state.bytes_in_flight(), data.len());

        let ack = 1001 + data.len() as u32;
        assert!(state.process_ack(0, ack, 1000, now + Duration::from_secs(2)));

        assert_eq!(state.buffered_bytes(), 0);
        assert_eq!(state.bytes_in_flight(), 0);

        assert!(state.retransmission(now).unwrap().is_none());
    }

    #[test]
    fn outgoing_segments_respect_negotiated_mss() {
        let now = Instant::now();
        let mut state = SendState::new(1000, 5000, 0, 536);

        state.queue_data(&vec![42; 1500], now);

        let first = state.next_segment(now).unwrap();
        let second = state.next_segment(now).unwrap();
        let third = state.next_segment(now).unwrap();

        assert_eq!(first.payload.len(), 536);
        assert_eq!(second.payload.len(), 536);
        assert_eq!(third.payload.len(), 428);

        assert_eq!(first.sequence_number, 1001);
        assert_eq!(second.sequence_number, 1537);
        assert_eq!(third.sequence_number, 2073);

        assert!(state.next_segment(now).is_none());
        assert_eq!(state.bytes_in_flight(), 1500);
    }

    #[test]
    fn retransmitted_segments_respect_negotiated_mss() {
        let now = Instant::now();
        let mut state = SendState::new(1000, 5000, 0, 300);

        state.queue_data(&vec![42; 1000], now);

        let original = state.next_segment(now).unwrap();
        assert_eq!(original.payload.len(), 300);

        let retry = state
            .retransmission(state.deadline().unwrap())
            .unwrap()
            .unwrap();

        assert_eq!(retry.payload.len(), 300);
        assert_eq!(retry.sequence_number, original.sequence_number);
        assert_eq!(retry.payload, original.payload);
    }

    #[test]
    fn fin_follows_data_and_a_cumulative_ack_frees_both() {
        let now = Instant::now();
        let mut state = SendState::new(100, 3, 0, 1000);

        state.queue_data(b"abcde", now);
        state.queue_close(now);
        state.queue_data(b"late", now);
        assert_eq!(state.next_segment(now).unwrap().payload, b"abc");
        assert!(state.next_segment(now).is_none());

        assert!(state.process_ack(0, 104, 3, now));
        assert_eq!(state.next_segment(now).unwrap().payload, b"de");
        let fin = state.next_segment(now).unwrap();
        assert_eq!(fin.sequence_number, 106);
        assert!(fin.fin);
        assert!(state.process_ack(0, 107, 3, now));
        assert_eq!(state.buffered_bytes(), 0);
        assert!(state.deadline().is_none());
    }
    #[test]
    fn rto_adapts_to_measured_rtt() {
        let now = Instant::now();
        let mut state = SendState::new(100, 1000, 0, 1000);

        state.queue_data(b"abc", now);
        state.next_segment(now).unwrap();

        let ack_time = now + Duration::from_millis(800);
        assert!(state.process_ack(0, 104, 1000, ack_time));

        assert_eq!(state.rto.srtt, Some(Duration::from_millis(800)));
        assert_eq!(state.rto.rttvar, Duration::from_millis(400));
        assert_eq!(state.rto.rto, Duration::from_millis(2400));

        state.queue_data(b"def", ack_time);
        state.next_segment(ack_time).unwrap();

        assert_eq!(
            state.deadline(),
            Some(ack_time + Duration::from_millis(2400))
        );
    }
    #[test]
    fn retransmission_uses_exponential_backoff() {
        let now = Instant::now();
        let mut state = SendState::new(100, 1000, 0, 1000);

        state.queue_data(b"abc", now);
        state.next_segment(now).unwrap();

        let first_retry = state.deadline().unwrap();
        assert_eq!(first_retry, now + Duration::from_secs(1));

        state.retransmission(first_retry).unwrap().unwrap();

        assert_eq!(state.rto.rto, Duration::from_secs(2));
        assert_eq!(state.deadline(), Some(first_retry + Duration::from_secs(2)));

        let second_retry = state.deadline().unwrap();
        state.retransmission(second_retry).unwrap().unwrap();

        assert_eq!(state.rto.rto, Duration::from_secs(4));
        assert_eq!(
            state.deadline(),
            Some(second_retry + Duration::from_secs(4))
        );
    }
    #[test]
    fn retransmitted_segments_do_not_update_rtt() {
        let now = Instant::now();
        let mut state = SendState::new(100, 1000, 0, 1000);

        state.queue_data(b"abc", now);
        state.next_segment(now).unwrap();

        let retry_time = state.deadline().unwrap();
        state.retransmission(retry_time).unwrap().unwrap();

        let ack_time = retry_time + Duration::from_millis(500);
        assert!(state.process_ack(0, 104, 1000, ack_time));

        assert!(state.rto.srtt.is_none());
        assert!(state.rtt_sample.is_none());
        assert!(state.rtt_blocked_until.is_none());
        assert_eq!(state.rto.rto, Duration::from_secs(2));

        // A subsequent original transmission can provide a new sample.
        state.queue_data(b"def", ack_time);
        state.next_segment(ack_time).unwrap();

        assert!(state.process_ack(0, 107, 1000, ack_time + Duration::from_millis(800)));

        assert_eq!(state.rto.srtt, Some(Duration::from_millis(800)));
        assert_eq!(state.rto.rto, Duration::from_millis(2400));
    }
}
