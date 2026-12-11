use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{self, Instant};
use tokio_util::sync::CancellationToken;

use crate::sending::SendEvent;

/// Default TCP payload limit for IPv4 peers that omit the MSS option.
pub const DEFAULT_IPV4_MSS: u16 = 536;

const FIRST_EPHEMERAL_PORT: u16 = 49152;
const RECEIVE_WINDOW: u16 = u16::MAX;
/// Maximum segment lifetime used by this educational TCP stack.
const MSL: Duration = Duration::from_secs(30);

/// Retain connections in TIME-WAIT for twice the MSL.
pub const TIME_WAIT_DURATION: Duration = Duration::from_secs(MSL.as_secs() * 2);

const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_CHECK_INTERVAL: Duration = Duration::from_millis(100);

pub type SharedManager = Arc<Mutex<TcpManager>>;
pub type SharedConnection = Arc<Mutex<Connection>>;

pub fn lock<T>(value: &Mutex<T>) -> io::Result<MutexGuard<'_, T>> {
    value
        .lock()
        .map_err(|_| io::Error::other("TCP state lock poisoned"))
}

/// The four addresses and ports that identify a TCP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectionKey {
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
}

/// The current phase of the TCP handshake, data transfer, or teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    Closing,
    CloseWait,
    LastAck,
    TimeWait,
    Closed,
}

/// State shared by the packet listener and the writer for one socket.
#[derive(Debug)]
pub struct Connection {
    pub key: ConnectionKey,
    // These are the initial sequence numbers of the peer and this endpoint.
    pub client_isn: u32,
    pub server_isn: u32,
    // The peer advertises how many bytes it can accept.
    pub peer_window: u16,
    /// Maximum TCP payload size advertised by the peer during the handshake.
    pub peer_mss: u16,
    // The next sequence number we expect from the peer.
    pub rcv_nxt: u32,
    // The next sequence number after everything the writer has sent.
    pub snd_nxt: u32,
    pub receive_window: u16,
    pub state: TcpState,
    pub socket_id: Option<u32>,
    pub event_tx: Option<mpsc::UnboundedSender<SendEvent>>,
    pub initiated_locally: bool,
    pub fin_seq: Option<u32>,
    // A queued close prevents new sends while earlier data drains.
    pub close_queued: bool,
    // Removing the connection wakes its sender, writer, and timers.
    pub stop: CancellationToken,
    pub handshake_done: CancellationToken,
    /// Deadline after which a TIME-WAIT connection can be removed.
    pub time_wait_deadline: Option<Instant>,

    // Bytes are indexed by their TCP sequence number until all preceding
    // bytes arrive.
    receive_buffer: HashMap<u32, u8>,

    // An out-of-order FIN is remembered until all preceding bytes arrive.
    pending_fin: Option<u32>,
}

impl Connection {
    /// Create a connection for an incoming SYN on a listening port.
    pub fn new_pending(
        key: ConnectionKey,
        client_isn: u32,
        server_isn: u32,
        peer_window: u16,
    ) -> Self {
        Self {
            key,
            client_isn,
            server_isn,
            peer_window,
            peer_mss: DEFAULT_IPV4_MSS,
            rcv_nxt: client_isn.wrapping_add(1),
            snd_nxt: server_isn.wrapping_add(1),
            receive_window: RECEIVE_WINDOW,
            state: TcpState::SynReceived,
            socket_id: None,
            event_tx: None,
            initiated_locally: false,
            fin_seq: None,
            close_queued: false,
            stop: CancellationToken::new(),
            handshake_done: CancellationToken::new(),
            time_wait_deadline: None,
            receive_buffer: HashMap::new(),
            pending_fin: None,
        }
    }

    /// Create a connection that is waiting for a SYN-ACK.
    pub fn new_active(key: ConnectionKey, local_isn: u32) -> Self {
        Self {
            key,
            client_isn: 0,
            server_isn: local_isn,
            peer_window: 0,
            peer_mss: DEFAULT_IPV4_MSS,
            rcv_nxt: 0,
            snd_nxt: local_isn.wrapping_add(1),
            receive_window: RECEIVE_WINDOW,
            state: TcpState::SynSent,
            socket_id: None,
            event_tx: None,
            initiated_locally: true,
            fin_seq: None,
            close_queued: false,
            stop: CancellationToken::new(),
            handshake_done: CancellationToken::new(),
            time_wait_deadline: None,
            receive_buffer: HashMap::new(),
            pending_fin: None,
        }
    }

    /// Validate the acknowledgment of our SYN and record the peer sequence number.
    pub fn receive_syn_ack(&mut self, seq: u32, ack: u32, window: u16) -> bool {
        if self.state != TcpState::SynSent || ack != self.server_isn.wrapping_add(1) {
            return false;
        }

        self.client_isn = seq;
        self.rcv_nxt = seq.wrapping_add(1);
        self.peer_window = window;
        self.state = TcpState::SynReceived;
        true
    }

    /// Send is allowed until the application queues a close, even after a peer FIN.
    pub fn can_send(&self) -> bool {
        !self.close_queued && matches!(self.state, TcpState::Established | TcpState::CloseWait)
    }

    /// The peer can send until we consume its FIN, even after we send our own.
    pub fn receive_open(&self) -> bool {
        matches!(
            self.state,
            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
        )
    }

    /// Put application bytes in the sender's queue before a close can be queued.
    pub fn queue_data(&self, data: &[u8]) -> bool {
        self.can_send()
            && self
            .event_tx
            .as_ref()
            .is_some_and(|tx| tx.send(SendEvent::QueueData(data.to_vec())).is_ok())
    }

    /// Queue the FIN on the same channel as application data so it follows those bytes.
    pub fn queue_close(&mut self) -> bool {
        if !self.can_send() {
            return false;
        }
        let Some(sender) = &self.event_tx else {
            return false;
        };
        if sender.send(SendEvent::QueueFin).is_err() {
            return false;
        }
        self.close_queued = true;
        true
    }

    /// Return the receive window currently available to advertise.
    ///
    /// Out-of-order bytes occupy buffer space, so they reduce the available
    /// window until the missing preceding bytes arrive.
    pub fn advertised_receive_window(&self) -> u16 {
        let buffered = self.receive_buffer.len().min(u16::MAX as usize) as u16;
        self.receive_window.saturating_sub(buffered)
    }

    /// Buffer payload by sequence number and return only newly contiguous
    /// bytes. Duplicate bytes are ignored.
    pub fn receive_data(&mut self, sequence_number: u32, payload: &[u8]) -> Vec<u8> {
        let mut delivered = Vec::new();

        if payload.is_empty() {
            return delivered;
        }

        let available_window = self.advertised_receive_window() as u32;
        let deliver_until = self.pending_fin.map_or(available_window, |fin| {
            available_window.min(fin.wrapping_sub(self.rcv_nxt))
        });

        if available_window == 0 {
            return delivered;
        }

        for (index, byte) in payload.iter().copied().enumerate() {
            let byte_sequence = sequence_number.wrapping_add(index as u32);
            let distance = byte_sequence.wrapping_sub(self.rcv_nxt);

            // Accept only bytes inside the current receive window and
            // forward half of the TCP sequence-number space.
            if distance < deliver_until {
                self.receive_buffer.entry(byte_sequence).or_insert(byte);
            }
        }

        // Deliver everything that is now contiguous.
        while self.pending_fin != Some(self.rcv_nxt) {
            let Some(byte) = self.receive_buffer.remove(&self.rcv_nxt) else {
                break;
            };
            delivered.push(byte);
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        }

        delivered
    }

    /// Remember a FIN. Its sequence number follows the segment's payload.
    /// An out-of-order FIN is held until all preceding bytes arrive.
    pub fn queue_fin(&mut self, fin_sequence: u32) {
        let distance = fin_sequence.wrapping_sub(self.rcv_nxt);

        if distance < self.advertised_receive_window() as u32 {
            match self.pending_fin {
                Some(existing) => {
                    let existing_distance = existing.wrapping_sub(self.rcv_nxt);

                    if distance < existing_distance {
                        self.pending_fin = Some(fin_sequence);
                    }
                }
                None => self.pending_fin = Some(fin_sequence),
            }
        }
    }

    /// Consume a remembered FIN once all preceding payload bytes have
    /// arrived. FIN consumes one sequence number.
    pub fn consume_ready_fin(&mut self) -> bool {
        if self.pending_fin == Some(self.rcv_nxt) {
            self.pending_fin = None;
            let fin_sequence = self.rcv_nxt;
            return self.receive_fin(fin_sequence);
        }

        false
    }

    /// Record the FIN that the sender sequenced after all queued data.
    pub fn begin_close(&mut self, fin_seq: u32) {
        let next_state = match self.state {
            TcpState::Established => TcpState::FinWait1,
            TcpState::CloseWait => TcpState::LastAck,
            _ => return,
        };

        self.snd_nxt = fin_seq.wrapping_add(1);
        self.fin_seq = Some(fin_seq);
        self.state = next_state;
    }

    /// Enter TIME-WAIT and retain the connection for twice the MSL.
    fn enter_time_wait(&mut self) {
        self.state = TcpState::TimeWait;
        self.restart_time_wait();
    }

    /// Restart TIME-WAIT when the peer retransmits its FIN.
    pub fn restart_time_wait(&mut self) {
        if self.state == TcpState::TimeWait {
            self.time_wait_deadline = Some(Instant::now() + TIME_WAIT_DURATION);
        }
    }

    /// Process acknowledgment of our FIN.
    pub fn acknowledge_fin(&mut self, ack: u32) -> bool {
        if self.fin_seq.map(|seq| seq.wrapping_add(1)) != Some(ack) {
            return false;
        }

        let next_state = match self.state {
            TcpState::FinWait1 => TcpState::FinWait2,
            TcpState::Closing => TcpState::TimeWait,
            TcpState::LastAck => TcpState::Closed,
            _ => return false,
        };

        if next_state == TcpState::TimeWait {
            self.enter_time_wait();
        } else {
            self.state = next_state;
        }
        true
    }

    /// Process an in-order incoming FIN.
    pub fn receive_fin(&mut self, seq: u32) -> bool {
        if seq != self.rcv_nxt {
            return false;
        }

        let next_state = match self.state {
            TcpState::Established => TcpState::CloseWait,
            TcpState::FinWait1 => TcpState::Closing,
            TcpState::FinWait2 => TcpState::TimeWait,
            _ => return false,
        };

        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        self.receive_buffer.clear();
        if next_state == TcpState::TimeWait {
            self.enter_time_wait();
        } else {
            self.state = next_state;
        }

        true
    }
}

/// Manage listeners and look up connections. Drop this lock before doing packet I/O.
#[derive(Debug)]
pub struct TcpManager {
    listeners: HashSet<u16>,
    connections: HashMap<ConnectionKey, SharedConnection>,
    socket_keys: HashMap<u32, ConnectionKey>,
    available_ports: BTreeSet<u16>,
    next_socket_id: u32,
    next_ephemeral_port: u16,
}

impl TcpManager {
    pub fn new() -> Self {
        Self {
            listeners: HashSet::new(),
            connections: HashMap::new(),
            socket_keys: HashMap::new(),
            available_ports: (FIRST_EPHEMERAL_PORT..=u16::MAX).collect(),
            next_socket_id: 1,
            next_ephemeral_port: FIRST_EPHEMERAL_PORT,
        }
    }

    pub fn register_listener(&mut self, port: u16) -> bool {
        if port == 0 || (port >= FIRST_EPHEMERAL_PORT && !self.available_ports.remove(&port)) {
            return false;
        }
        self.listeners.insert(port)
    }

    pub fn get_connection(&self, key: &ConnectionKey) -> Option<SharedConnection> {
        self.connections.get(key).cloned()
    }

    pub fn get_by_socket_id(&self, socket_id: u32) -> Option<SharedConnection> {
        self.get_connection(self.socket_keys.get(&socket_id)?)
    }

    pub fn insert_pending(&mut self, connection: Connection) -> Option<SharedConnection> {
        let key = connection.key;
        if !self.listeners.contains(&key.local_port) || self.connections.contains_key(&key) {
            return None;
        }
        Some(self.insert(connection))
    }

    fn insert(&mut self, connection: Connection) -> SharedConnection {
        let key = connection.key;
        let connection = Arc::new(Mutex::new(connection));
        self.connections.insert(key, connection.clone());
        connection
    }

    pub fn establish(
        &mut self,
        key: &ConnectionKey,
        event_tx: mpsc::UnboundedSender<SendEvent>,
    ) -> io::Result<Option<u32>> {
        let Some(connection) = self.connections.get(key) else {
            return Ok(None);
        };
        let mut connection = lock(connection)?;
        if connection.state != TcpState::SynReceived {
            return Ok(None);
        }

        let socket_id = self.next_socket_id;
        self.next_socket_id = self.next_socket_id.wrapping_add(1);
        self.socket_keys.insert(socket_id, *key);
        connection.state = TcpState::Established;
        connection.socket_id = Some(socket_id);
        connection.event_tx = Some(event_tx);
        connection.handshake_done.cancel();
        Ok(Some(socket_id))
    }

    /// Take a snapshot for exit so each socket can close outside the manager lock.
    pub fn shutdown_connections(&mut self) -> Vec<SharedConnection> {
        self.listeners.clear();
        self.connections.values().cloned().collect()
    }

    /// Remove this connection only if its tuple still points to the same socket.
    pub fn remove_connection(
        &mut self,
        key: &ConnectionKey,
        expected: &SharedConnection,
    ) -> io::Result<()> {
        if self
            .connections
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, expected))
        {
            let connection = lock(expected)?;
            self.connections.remove(key);
            if let Some(id) = connection.socket_id {
                self.socket_keys.remove(&id);
            }
            if connection.initiated_locally {
                self.available_ports.insert(key.local_port);
            }
            connection.stop.cancel();
        }
        Ok(())
    }

    /// Allocate the next free ephemeral port without scanning the connection table.
    pub fn create_active(
        &mut self,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        local_isn: u32,
    ) -> Option<SharedConnection> {
        if remote_port == 0 {
            return None;
        }

        let port = self
            .available_ports
            .range(self.next_ephemeral_port..)
            .next()
            .or_else(|| self.available_ports.first())
            .copied()?;
        self.available_ports.remove(&port);
        self.next_ephemeral_port = port.checked_add(1).unwrap_or(FIRST_EPHEMERAL_PORT);
        let key = ConnectionKey {
            local_ip,
            local_port: port,
            remote_ip,
            remote_port,
        };
        Some(self.insert(Connection::new_active(key, local_isn)))
    }
}

/// Queue the remaining closes and wait for sockets that were already closing.
pub async fn close_connections(manager: &SharedManager) -> std::io::Result<()> {
    let connections = lock(manager)?.shutdown_connections();
    if !connections.is_empty() {
        eprintln!("Waiting for {} connection(s) to close.", connections.len());
    }
    for connection in &connections {
        let pending = {
            let mut state = lock(connection)?;
            if matches!(state.state, TcpState::SynSent | TcpState::SynReceived) {
                state.state = TcpState::Closed;
                Some(state.key)
            } else {
                state.queue_close();
                None
            }
        };
        if let Some(key) = pending {
            lock(manager)?.remove_connection(&key, connection)?;
        }
    }

    let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
    loop {
        let mut closing = false;
        for connection in &connections {
            let state = lock(connection)?;
            closing |= !state.stop.is_cancelled()
                && !matches!(state.state, TcpState::Closed | TcpState::TimeWait);
        }
        if !closing {
            break;
        }
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "Timed out waiting for TCP connections to close",
            ));
        }
        time::sleep(SHUTDOWN_CHECK_INTERVAL).await;
    }
    eprintln!("Exiting.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn make_key(remote_port: u16) -> ConnectionKey {
        ConnectionKey {
            local_ip: Ipv4Addr::new(10, 0, 0, 1),
            local_port: 8080,
            remote_ip: Ipv4Addr::new(10, 0, 0, 2),
            remote_port,
        }
    }

    fn make_connection(key: ConnectionKey) -> Connection {
        Connection::new_pending(key, 1000, 2000, 65535)
    }

    #[test]
    fn listener_must_be_registered_before_connection_insert() {
        let mut manager = TcpManager::new();
        let key = make_key(50000);

        assert!(manager.insert_pending(make_connection(key)).is_none());
        assert!(manager.connections.is_empty());

        assert!(manager.register_listener(8080));
        assert!(manager.insert_pending(make_connection(key)).is_some());
        assert_eq!(manager.connections.len(), 1);
    }

    #[test]
    fn multiple_clients_can_use_the_same_listening_port() {
        let mut manager = TcpManager::new();

        assert!(manager.register_listener(8080));

        let first_key = make_key(50000);
        let second_key = make_key(50001);

        assert!(manager.insert_pending(make_connection(first_key)).is_some());
        assert!(manager
            .insert_pending(make_connection(second_key))
            .is_some());
        assert_eq!(manager.connections.len(), 2);
    }

    #[test]
    fn duplicate_four_tuple_is_rejected() {
        let mut manager = TcpManager::new();

        assert!(manager.register_listener(8080));

        let key = make_key(50000);

        assert!(manager.insert_pending(make_connection(key)).is_some());
        assert!(manager.insert_pending(make_connection(key)).is_none());
    }

    #[tokio::test]
    async fn established_connections_get_distinct_socket_ids() {
        let mut manager = TcpManager::new();

        assert!(manager.register_listener(8080));

        let first_key = make_key(50000);
        let second_key = make_key(50001);

        assert!(manager.insert_pending(make_connection(first_key)).is_some());
        assert!(manager
            .insert_pending(make_connection(second_key))
            .is_some());

        let (first_tx, _first_rx) = mpsc::unbounded_channel();
        let (second_tx, _second_rx) = mpsc::unbounded_channel();

        let first_socket = manager.establish(&first_key, first_tx).unwrap().unwrap();
        let second_socket = manager.establish(&second_key, second_tx).unwrap().unwrap();

        assert_ne!(first_socket, second_socket);
    }

    #[test]
    fn listener_registration_rejects_port_zero_and_duplicates() {
        let mut manager = TcpManager::new();

        assert!(!manager.register_listener(0));
        assert!(manager.register_listener(8080));
        assert!(!manager.register_listener(8080));
    }

    #[test]
    fn socket_remains_accessible_after_close_begins() {
        let mut manager = TcpManager::new();

        assert!(manager.register_listener(8080));

        let key = make_key(50000);

        assert!(manager.insert_pending(make_connection(key)).is_some());

        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let socket_id = manager.establish(&key, event_tx).unwrap().unwrap();

        let connection = manager.get_by_socket_id(socket_id).unwrap();
        let mut connection = lock(&connection).unwrap();
        let fin_seq = connection.snd_nxt;
        connection.begin_close(fin_seq);

        assert_eq!(connection.state, TcpState::FinWait1);
        assert_eq!(connection.fin_seq, Some(fin_seq));
    }

    #[test]
    fn closing_one_socket_does_not_remove_another() {
        let mut manager = TcpManager::new();

        assert!(manager.register_listener(8080));

        let first_key = make_key(50000);
        let second_key = make_key(50001);

        assert!(manager.insert_pending(make_connection(first_key)).is_some());
        assert!(manager
            .insert_pending(make_connection(second_key))
            .is_some());

        let (first_tx, _first_rx) = mpsc::unbounded_channel();
        let (second_tx, _second_rx) = mpsc::unbounded_channel();

        let first_id = manager.establish(&first_key, first_tx).unwrap().unwrap();
        let second_id = manager.establish(&second_key, second_tx).unwrap().unwrap();

        let first = manager.get_by_socket_id(first_id).unwrap();
        let fin_seq = lock(&first).unwrap().snd_nxt;
        lock(&first).unwrap().begin_close(fin_seq);

        assert!(manager.get_by_socket_id(first_id).is_some());
        assert!(manager.get_by_socket_id(second_id).is_some());

        manager.remove_connection(&first_key, &first).unwrap();

        assert!(manager.get_by_socket_id(first_id).is_none());
        assert!(manager.get_by_socket_id(second_id).is_some());
    }

    #[test]
    fn closed_connections_are_cleaned_up() {
        let mut manager = TcpManager::new();

        assert!(manager.register_listener(8080));

        let key = make_key(50000);

        assert!(manager.insert_pending(make_connection(key)).is_some());

        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let socket_id = manager.establish(&key, event_tx).unwrap().unwrap();

        let connection = manager.get_by_socket_id(socket_id).unwrap();
        lock(&connection).unwrap().state = TcpState::Closed;
        manager.remove_connection(&key, &connection).unwrap();

        assert!(lock(&connection).unwrap().stop.is_cancelled());
        assert!(manager.connections.is_empty());
    }

    #[test]
    fn out_of_order_data_is_buffered_and_delivered_in_order() {
        let key = make_key(50000);
        let mut connection = make_connection(key);

        connection.state = TcpState::Established;

        assert!(connection.receive_data(1006, b"world").is_empty());
        assert_eq!(connection.rcv_nxt, 1001);

        assert_eq!(
            connection.receive_data(1001, b"hello"),
            b"helloworld".to_vec()
        );

        assert_eq!(connection.rcv_nxt, 1011);
    }

    #[test]
    fn duplicate_data_is_not_delivered_twice() {
        let key = make_key(50000);
        let mut connection = make_connection(key);

        assert_eq!(connection.receive_data(1001, b"abc"), b"abc".to_vec());

        assert!(connection.receive_data(1001, b"abc").is_empty());
        assert_eq!(connection.rcv_nxt, 1004);
    }

    #[test]
    fn fin_waits_for_missing_payload_before_being_consumed() {
        let key = make_key(50000);
        let mut connection = make_connection(key);

        connection.state = TcpState::Established;
        connection.queue_fin(1004);

        assert!(!connection.consume_ready_fin());

        assert_eq!(connection.receive_data(1001, b"abc"), b"abc".to_vec());

        assert!(connection.consume_ready_fin());
        assert_eq!(connection.rcv_nxt, 1005);
        assert_eq!(connection.state, TcpState::CloseWait);
    }

    #[test]
    fn receive_sequence_numbers_wrap_correctly() {
        let key = make_key(50000);
        let mut connection = make_connection(key);

        connection.rcv_nxt = u32::MAX - 1;

        assert_eq!(
            connection.receive_data(u32::MAX - 1, b"abc"),
            b"abc".to_vec()
        );

        assert_eq!(connection.rcv_nxt, 1);
    }

    #[test]
    fn out_of_order_buffer_reduces_advertised_window() {
        let key = make_key(50000);
        let mut connection = make_connection(key);

        connection.state = TcpState::Established;

        assert_eq!(connection.advertised_receive_window(), 65535);

        assert!(connection.receive_data(1006, b"world").is_empty());

        assert_eq!(connection.advertised_receive_window(), 65530);

        assert_eq!(
            connection.receive_data(1001, b"hello"),
            b"helloworld".to_vec()
        );

        assert_eq!(connection.advertised_receive_window(), 65535);
    }

    #[test]
    fn incoming_fin_transitions_established_connection_to_close_wait() {
        let key = make_key(50000);
        let mut connection = make_connection(key);

        connection.state = TcpState::Established;

        assert!(connection.receive_fin(1001));
        assert_eq!(connection.rcv_nxt, 1002);
        assert_eq!(connection.state, TcpState::CloseWait);
    }

    #[test]
    fn acknowledged_fin_transitions_fin_wait_one_to_fin_wait_two() {
        let key = make_key(50000);
        let mut connection = make_connection(key);

        connection.state = TcpState::Established;
        let fin_seq = connection.snd_nxt;
        connection.begin_close(fin_seq);

        assert!(connection.acknowledge_fin(fin_seq.wrapping_add(1)));
        assert_eq!(connection.state, TcpState::FinWait2);
    }
}
