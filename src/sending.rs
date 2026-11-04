use std::collections::VecDeque;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{self, Instant, MissedTickBehavior};

#[derive(Debug, Clone)]
pub struct OutgoingSegment {
    pub sequence_number: u32,
    pub payload: Vec<u8>,
}

#[derive(Debug)]
pub enum SendEvent {
    QueueData(Vec<u8>),
    AckReceived { ack_number: u32, advertised_window: u16 },
}

#[derive(Debug)]
pub struct SendState {
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: u16,
    send_buffer: VecDeque<u8>,
    retransmit_at: Option<Instant>,
}

impl SendState {
    pub fn new(server_isn: u32, peer_window: u16) -> Self {
        let first_seq = server_isn.wrapping_add(1);
        Self { snd_una: first_seq, snd_nxt: first_seq, snd_wnd: peer_window, send_buffer: VecDeque::new(), retransmit_at: None }
    }

    pub fn queue_data(&mut self, data: &[u8]) {
        self.send_buffer.extend(data.iter().copied());
    }

    pub fn buffered_bytes(&self) -> usize { self.send_buffer.len() }

    pub fn bytes_in_flight(&self) -> u32 { self.snd_nxt.wrapping_sub(self.snd_una) }

    pub fn available_window(&self) -> usize {
        (self.snd_wnd as usize).saturating_sub(self.bytes_in_flight() as usize)
    }

    pub fn next_segment(&mut self, mss: usize, rto: Duration) -> Option<OutgoingSegment> {
        if mss == 0 { return None; }
        let already_sent = self.bytes_in_flight() as usize;
        let count = self.send_buffer.len().saturating_sub(already_sent)
            .min(self.available_window()).min(mss);
        if count == 0 { return None; }
        let payload = self.send_buffer.iter().skip(already_sent).take(count).copied().collect();
        let segment = OutgoingSegment { sequence_number: self.snd_nxt, payload };
        self.snd_nxt = self.snd_nxt.wrapping_add(count as u32);
        if self.retransmit_at.is_none() { self.retransmit_at = Some(Instant::now() + rto); }
        Some(segment)
    }
    pub fn process_ack(&mut self, ack_number: u32, advertised_window: u16, rto: Duration) -> bool {
        let advanced = ack_number.wrapping_sub(self.snd_una);
        if advanced > self.bytes_in_flight() { return false; }
        self.snd_wnd = advertised_window;
        if advanced == 0 { return true; }
        self.send_buffer.drain(..advanced as usize);
        self.snd_una = ack_number;
        self.retransmit_at = if self.bytes_in_flight() == 0 { None } else { Some(Instant::now() + rto) };
        true
    }

    pub fn retransmission(&mut self, mss: usize, rto: Duration) -> Option<OutgoingSegment> {
        if mss == 0 || self.bytes_in_flight() == 0 ||
            !self.retransmit_at.is_some_and(|deadline| Instant::now() >= deadline) { return None; }
        let count = (self.bytes_in_flight() as usize).min(mss);
        let payload = self.send_buffer.iter().take(count).copied().collect();
        self.retransmit_at = Some(Instant::now() + rto);
        Some(OutgoingSegment { sequence_number: self.snd_una, payload })
    }
}

pub async fn sender_task(
    mut state: SendState,
    mut event_rx: mpsc::Receiver<SendEvent>,
    segment_tx: mpsc::Sender<OutgoingSegment>,
) {
    const MSS: usize = 1000;
    const RTO: Duration = Duration::from_secs(1);
    let mut ticker = time::interval(Duration::from_millis(100));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            event = event_rx.recv() => {
                match event {
                    Some(SendEvent::QueueData(data)) => state.queue_data(&data),
                    Some(SendEvent::AckReceived { ack_number, advertised_window }) => {
                        state.process_ack(ack_number, advertised_window, RTO);
                    }
                    None => break,
                }
                while let Some(segment) = state.next_segment(MSS, RTO) {
                    if segment_tx.send(segment).await.is_err() { return; }
                }
            }
            _ = ticker.tick() => {
                if let Some(segment) = state.retransmission(MSS, RTO) {
                    if segment_tx.send(segment).await.is_err() { return; }
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_respect_window() {
        let rto = Duration::from_secs(1);
        let mut state = SendState::new(1000, 1500);
        state.queue_data(&vec![42; 3000]);
        let first = state.next_segment(1000, rto).unwrap();
        let second = state.next_segment(1000, rto).unwrap();
        assert_eq!((first.sequence_number, first.payload.len()), (1001, 1000));
        assert_eq!((second.sequence_number, second.payload.len()), (2001, 500));
        assert!(state.next_segment(1000, rto).is_none());
        assert_eq!(state.bytes_in_flight(), 1500);
    }

    #[test]
    fn ack_frees_bytes_and_opens_window() {
        let rto = Duration::from_secs(1);
        let mut state = SendState::new(1000, 1000);
        state.queue_data(&vec![7; 2000]);
        state.next_segment(1000, rto).unwrap();
        assert!(state.process_ack(1501, 1000, rto));
        assert_eq!(state.buffered_bytes(), 1500);
        let next = state.next_segment(1000, rto).unwrap();
        assert_eq!(next.sequence_number, 2001);
        assert_eq!(next.payload.len(), 500);
        assert!(!state.process_ack(5000, 1000, rto));
    }

    #[test]
    fn retransmits_oldest_unacked_bytes() {
        let rto = Duration::from_millis(1);
        let mut state = SendState::new(100, 1000);
        state.queue_data(&[1, 2, 3]);
        state.next_segment(1000, rto).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        let retry = state.retransmission(1000, rto).unwrap();
        assert_eq!(retry.sequence_number, 101);
        assert_eq!(retry.payload, vec![1, 2, 3]);
        assert_eq!(state.snd_nxt, 104);
    }

    #[test]
    fn sequence_numbers_wrap() {
        let rto = Duration::from_secs(1);
        let mut state = SendState::new(u32::MAX - 1, 1000);
        state.queue_data(&[1, 2, 3]);
        let segment = state.next_segment(1000, rto).unwrap();
        assert_eq!(segment.sequence_number, u32::MAX);
        assert_eq!(state.snd_nxt, 2);
        assert!(state.process_ack(2, 1000, rto));
        assert_eq!(state.buffered_bytes(), 0);
    }

    #[tokio::test]
    async fn sender_uses_channels() {
        let (event_tx, event_rx) = mpsc::channel(10);
        let (segment_tx, mut segment_rx) = mpsc::channel(10);
        let handle = tokio::spawn(sender_task(SendState::new(100, 1000), event_rx, segment_tx));
        event_tx.send(SendEvent::QueueData(vec![1, 2, 3])).await.unwrap();
        let segment = segment_rx.recv().await.unwrap();
        assert_eq!(segment.sequence_number, 101);
        assert_eq!(segment.payload, vec![1, 2, 3]);
        drop(event_tx);
        handle.await.unwrap();
    }
    #[test]
    fn large_message_respects_sliding_window() {
        let rto = Duration::from_secs(1);
        let mut state = SendState::new(1000, 2000);

        let original: Vec<u8> = (0..100_000)
            .map(|i| (i % 256) as u8)
            .collect();

        state.queue_data(&original);

        let mut received = Vec::new();
        let mut expected_seq = 1001u32;

        while received.len() < original.len() {
            let segment = state
                .next_segment(1000, rto)
                .expect("Sender stopped before sending all data");

            assert_eq!(segment.sequence_number, expected_seq);
            assert!(state.bytes_in_flight() <= 2000);

            expected_seq = expected_seq.wrapping_add(segment.payload.len() as u32);
            received.extend_from_slice(&segment.payload);

            assert!(state.process_ack(expected_seq, 2000, rto));
        }

        assert_eq!(received, original);
        assert_eq!(state.buffered_bytes(), 0);
        assert_eq!(state.bytes_in_flight(), 0);
    }
    #[test]
    fn zero_window_stops_and_resumes_sending() {
        let rto = Duration::from_secs(1);
        let mut state = SendState::new(1000, 1000);

        state.queue_data(&vec![42; 3000]);

        let first = state.next_segment(1000, rto).unwrap();
        assert_eq!(first.sequence_number, 1001);
        assert_eq!(first.payload.len(), 1000);
        assert_eq!(state.bytes_in_flight(), 1000);

        assert!(state.process_ack(2001, 0, rto));

        assert_eq!(state.available_window(), 0);
        assert!(state.next_segment(1000, rto).is_none());
        assert_eq!(state.buffered_bytes(), 2000);

        assert!(state.process_ack(2001, 1000, rto));

        let second = state.next_segment(1000, rto).unwrap();
        assert_eq!(second.sequence_number, 2001);
        assert_eq!(second.payload.len(), 1000);
        assert_eq!(state.bytes_in_flight(), 1000);

        assert!(state.process_ack(3001, 1000, rto));

        let third = state.next_segment(1000, rto).unwrap();
        assert_eq!(third.sequence_number, 3001);
        assert_eq!(third.payload.len(), 1000);

        assert!(state.process_ack(4001, 1000, rto));
        assert_eq!(state.buffered_bytes(), 0);
        assert_eq!(state.bytes_in_flight(), 0);
    }
    #[test]
    fn lost_segment_is_retransmitted_and_acknowledged() {
        let rto = Duration::from_millis(1);
        let mut state = SendState::new(1000, 1000);

        let data = b"ImportantTCPData";
        state.queue_data(data);

        let first = state.next_segment(1000, rto).unwrap();
        assert_eq!(first.sequence_number, 1001);
        assert_eq!(first.payload, data);

        std::thread::sleep(Duration::from_millis(5));

        let retry = state.retransmission(1000, rto).unwrap();
        assert_eq!(retry.sequence_number, first.sequence_number);
        assert_eq!(retry.payload, first.payload);

        assert_eq!(state.bytes_in_flight(), data.len() as u32);

        let ack = 1001 + data.len() as u32;
        assert!(state.process_ack(ack, 1000, rto));

        assert_eq!(state.buffered_bytes(), 0);
        assert_eq!(state.bytes_in_flight(), 0);

        std::thread::sleep(Duration::from_millis(5));
        assert!(state.retransmission(1000, rto).is_none());
    }
    #[test]
    fn partial_ack_with_multiple_outstanding_segments() {
        let rto = Duration::from_secs(1);
        let mut state = SendState::new(1000, 2000);

        let data: Vec<u8> = (0..3000)
            .map(|i| (i % 256) as u8)
            .collect();

        state.queue_data(&data);

        let first = state.next_segment(1000, rto).unwrap();
        let second = state.next_segment(1000, rto).unwrap();

        assert_eq!(first.sequence_number, 1001);
        assert_eq!(first.payload, data[0..1000]);
        assert_eq!(second.sequence_number, 2001);
        assert_eq!(second.payload, data[1000..2000]);

        assert_eq!(state.bytes_in_flight(), 2000);
        assert!(state.next_segment(1000, rto).is_none());

        assert!(state.process_ack(1501, 2000, rto));

        assert_eq!(state.buffered_bytes(), 2500);
        assert_eq!(state.bytes_in_flight(), 1500);
        assert_eq!(state.available_window(), 500);

        let third = state.next_segment(1000, rto).unwrap();

        assert_eq!(third.sequence_number, 3001);
        assert_eq!(third.payload, data[2000..2500]);
        assert_eq!(state.bytes_in_flight(), 2000);

        assert!(state.process_ack(3001, 2000, rto));

        assert_eq!(state.buffered_bytes(), 1000);
        assert_eq!(state.bytes_in_flight(), 500);

        let fourth = state.next_segment(1000, rto).unwrap();

        assert_eq!(fourth.sequence_number, 3501);
        assert_eq!(fourth.payload, data[2500..3000]);

        assert!(state.process_ack(4001, 2000, rto));

        assert_eq!(state.buffered_bytes(), 0);
        assert_eq!(state.bytes_in_flight(), 0);
    }
}
