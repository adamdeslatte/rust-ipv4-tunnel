use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use tokio::sync::mpsc;

use crate::sending::SendEvent;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectionKey {
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
}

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

#[derive(Debug)]
pub struct Connection {
    pub key: ConnectionKey,
    pub client_isn: u32,
    pub server_isn: u32,
    pub peer_window: u16,
    pub rcv_nxt: u32,
    pub snd_nxt: u32,
    pub receive_window: u16,
    pub state: TcpState,
    pub socket_id: Option<u32>,
    pub event_tx: Option<mpsc::Sender<SendEvent>>,
    pub initiated_locally: bool,
    pub fin_seq: Option<u32>,

    // Bytes are indexed by their TCP sequence number until all preceding
    // bytes arrive.
    receive_buffer: HashMap<u32, u8>,

    // An out-of-order FIN is remembered until all preceding bytes arrive.
    pending_fin: Option<u32>,
}

impl Connection {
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
            rcv_nxt: client_isn.wrapping_add(1),
            snd_nxt: server_isn.wrapping_add(1),
            receive_window: 65535,
            state: TcpState::SynReceived,
            socket_id: None,
            event_tx: None,
            initiated_locally: false,
            fin_seq: None,
            receive_buffer: HashMap::new(),
            pending_fin: None,
        }
    }

    pub fn new_active(key: ConnectionKey, local_isn: u32) -> Self {
        Self {
            key,
            client_isn: 0,
            server_isn: local_isn,
            peer_window: 0,
            rcv_nxt: 0,
            snd_nxt: local_isn.wrapping_add(1),
            receive_window: 65535,
            state: TcpState::SynSent,
            socket_id: None,
            event_tx: None,
            initiated_locally: true,
            fin_seq: None,
            receive_buffer: HashMap::new(),
            pending_fin: None,
        }
    }

    pub fn receive_syn_ack(
        &mut self,
        seq: u32,
        ack: u32,
        window: u16,
    ) -> bool {
        if self.state != TcpState::SynSent
            || ack != self.server_isn.wrapping_add(1)
        {
            return false;
        }

        self.client_isn = seq;
        self.rcv_nxt = seq.wrapping_add(1);
        self.peer_window = window;
        self.state = TcpState::SynReceived;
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
    pub fn receive_data(
        &mut self,
        sequence_number: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut delivered = Vec::new();

        if payload.is_empty() {
            return delivered;
        }

        let available_window = self.advertised_receive_window() as u32;

        if available_window == 0 {
            return delivered;
        }

        for (index, byte) in payload.iter().copied().enumerate() {
            let byte_sequence = sequence_number.wrapping_add(index as u32);
            let distance = byte_sequence.wrapping_sub(self.rcv_nxt);

            // Accept only bytes inside the current receive window and
            // forward half of the TCP sequence-number space.
            if distance < available_window && distance < (1u32 << 31) {
                self.receive_buffer
                    .entry(byte_sequence)
                    .or_insert(byte);
            }
        }

        // Deliver everything that is now contiguous.
        while let Some(byte) = self.receive_buffer.remove(&self.rcv_nxt) {
            delivered.push(byte);
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        }

        delivered
    }

    /// Remember a FIN. Its sequence number follows the segment's payload.
    /// An out-of-order FIN is held until all preceding bytes arrive.
    pub fn queue_fin(&mut self, fin_sequence: u32) {
        let distance = fin_sequence.wrapping_sub(self.rcv_nxt);

        if distance < self.receive_window as u32
            && distance < (1u32 << 31)
        {
            match self.pending_fin {
                Some(existing) => {
                    let existing_distance =
                        existing.wrapping_sub(self.rcv_nxt);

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

    /// Begin local connection closure. The caller must transmit a FIN using
    /// the returned sequence number.
    pub fn begin_close(&mut self) -> Option<u32> {
        let next_state = match self.state {
            TcpState::Established => TcpState::FinWait1,
            TcpState::CloseWait => TcpState::LastAck,
            _ => return None,
        };

        let fin_seq = self.snd_nxt;
        self.snd_nxt = self.snd_nxt.wrapping_add(1);
        self.fin_seq = Some(fin_seq);
        self.state = next_state;

        Some(fin_seq)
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

        self.state = next_state;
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
        self.state = next_state;

        true
    }
}

#[derive(Debug, Default)]
pub struct TcpManager {
    pub listeners: HashSet<u16>,
    pub connections: HashMap<ConnectionKey, Connection>,
    next_socket_id: u32,
    next_ephemeral_port: u16,
}

impl TcpManager {
    pub fn new() -> Self {
        Self {
            listeners: HashSet::new(),
            connections: HashMap::new(),
            next_socket_id: 1,
            next_ephemeral_port: 49152,
        }
    }

    pub fn register_listener(&mut self, port: u16) -> bool {
        if port == 0
            || self.connections.keys().any(|key| key.local_port == port)
        {
            return false;
        }

        self.listeners.insert(port)
    }

    pub fn is_listening(&self, port: u16) -> bool {
        self.listeners.contains(&port)
    }

    pub fn get_connection(
        &self,
        key: &ConnectionKey,
    ) -> Option<&Connection> {
        self.connections.get(key)
    }

    pub fn get_connection_mut(
        &mut self,
        key: &ConnectionKey,
    ) -> Option<&mut Connection> {
        self.connections.get_mut(key)
    }

    pub fn insert_pending(&mut self, connection: Connection) -> bool {
        if !self.is_listening(connection.key.local_port)
            || self.connections.contains_key(&connection.key)
        {
            return false;
        }

        self.connections.insert(connection.key, connection);
        true
    }

    pub fn establish(
        &mut self,
        key: &ConnectionKey,
        event_tx: mpsc::Sender<SendEvent>,
    ) -> Option<u32> {
        let connection = self.connections.get_mut(key)?;

        if connection.state != TcpState::SynReceived {
            return None;
        }

        let socket_id = self.next_socket_id;
        self.next_socket_id = self.next_socket_id.wrapping_add(1);

        connection.state = TcpState::Established;
        connection.socket_id = Some(socket_id);
        connection.event_tx = Some(event_tx);

        Some(socket_id)
    }

    pub fn get_by_socket_id(&self, socket_id: u32) -> Option<&Connection> {
        self.connections.values().find(|connection| {
            connection.socket_id == Some(socket_id)
                && connection.state != TcpState::Closed
        })
    }

    pub fn get_by_socket_id_mut(
        &mut self,
        socket_id: u32,
    ) -> Option<&mut Connection> {
        self.connections.values_mut().find(|connection| {
            connection.socket_id == Some(socket_id)
                && connection.state != TcpState::Closed
        })
    }

    pub fn active_socket_ids(&self) -> Vec<u32> {
        self.connections
            .values()
            .filter_map(|connection| {
                if connection.state != TcpState::Closed {
                    connection.socket_id
                } else {
                    None
                }
            })
            .collect()
    }

    pub fn remove_connection(
        &mut self,
        key: &ConnectionKey,
    ) -> Option<Connection> {
        self.connections.remove(key)
    }

    pub fn remove_by_socket_id(
        &mut self,
        socket_id: u32,
    ) -> Option<Connection> {
        let key = self.connections.iter().find_map(|(key, connection)| {
            if connection.socket_id == Some(socket_id) {
                Some(*key)
            } else {
                None
            }
        })?;

        self.connections.remove(&key)
    }

    pub fn cleanup_closed_connections(&mut self) -> usize {
        let before = self.connections.len();

        self.connections
            .retain(|_, connection| connection.state != TcpState::Closed);

        before - self.connections.len()
    }

    pub fn create_active(
        &mut self,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        local_isn: u32,
    ) -> Option<ConnectionKey> {
        if remote_port == 0 {
            return None;
        }

        for _ in 0..16384 {
            let port = self.next_ephemeral_port;

            self.next_ephemeral_port = if port == 65535 {
                49152
            } else {
                port + 1
            };

            if self.listeners.contains(&port)
                || self.connections.keys().any(|key| key.local_port == port)
            {
                continue;
            }

            let key = ConnectionKey {
                local_ip,
                local_port: port,
                remote_ip,
                remote_port,
            };

            self.connections
                .insert(key, Connection::new_active(key, local_isn));

            return Some(key);
        }

        None
    }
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

        assert!(!manager.insert_pending(make_connection(key)));
        assert!(manager.connections.is_empty());

        assert!(manager.register_listener(8080));
        assert!(manager.insert_pending(make_connection(key)));
        assert_eq!(manager.connections.len(), 1);
    }

    #[test]
    fn multiple_clients_can_use_the_same_listening_port() {
        let mut manager = TcpManager::new();

        assert!(manager.register_listener(8080));

        let first_key = make_key(50000);
        let second_key = make_key(50001);

        assert!(manager.insert_pending(make_connection(first_key)));
        assert!(manager.insert_pending(make_connection(second_key)));
        assert_eq!(manager.connections.len(), 2);
    }

    #[test]
    fn duplicate_four_tuple_is_rejected() {
        let mut manager = TcpManager::new();

        assert!(manager.register_listener(8080));

        let key = make_key(50000);

        assert!(manager.insert_pending(make_connection(key)));
        assert!(!manager.insert_pending(make_connection(key)));
    }

    #[tokio::test]
    async fn established_connections_get_distinct_socket_ids() {
        let mut manager = TcpManager::new();

        assert!(manager.register_listener(8080));

        let first_key = make_key(50000);
        let second_key = make_key(50001);

        assert!(manager.insert_pending(make_connection(first_key)));
        assert!(manager.insert_pending(make_connection(second_key)));

        let (first_tx, _first_rx) = mpsc::channel(1);
        let (second_tx, _second_rx) = mpsc::channel(1);

        let first_socket = manager.establish(&first_key, first_tx).unwrap();
        let second_socket = manager.establish(&second_key, second_tx).unwrap();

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

        assert!(manager.insert_pending(make_connection(key)));

        let (event_tx, _event_rx) = mpsc::channel(1);
        let socket_id = manager.establish(&key, event_tx).unwrap();

        let fin_seq = manager
            .get_by_socket_id_mut(socket_id)
            .unwrap()
            .begin_close()
            .unwrap();

        let connection = manager.get_by_socket_id(socket_id).unwrap();

        assert_eq!(connection.state, TcpState::FinWait1);
        assert_eq!(connection.fin_seq, Some(fin_seq));
    }

    #[test]
    fn closing_one_socket_does_not_remove_another() {
        let mut manager = TcpManager::new();

        assert!(manager.register_listener(8080));

        let first_key = make_key(50000);
        let second_key = make_key(50001);

        assert!(manager.insert_pending(make_connection(first_key)));
        assert!(manager.insert_pending(make_connection(second_key)));

        let (first_tx, _first_rx) = mpsc::channel(1);
        let (second_tx, _second_rx) = mpsc::channel(1);

        let first_id = manager.establish(&first_key, first_tx).unwrap();
        let second_id = manager.establish(&second_key, second_tx).unwrap();

        manager
            .get_by_socket_id_mut(first_id)
            .unwrap()
            .begin_close()
            .unwrap();

        assert!(manager.get_by_socket_id(first_id).is_some());
        assert!(manager.get_by_socket_id(second_id).is_some());

        manager.remove_by_socket_id(first_id);

        assert!(manager.get_by_socket_id(first_id).is_none());
        assert!(manager.get_by_socket_id(second_id).is_some());
    }

    #[test]
    fn closed_connections_are_cleaned_up() {
        let mut manager = TcpManager::new();

        assert!(manager.register_listener(8080));

        let key = make_key(50000);

        assert!(manager.insert_pending(make_connection(key)));

        let (event_tx, _event_rx) = mpsc::channel(1);
        let socket_id = manager.establish(&key, event_tx).unwrap();

        manager.get_by_socket_id_mut(socket_id).unwrap().state =
            TcpState::Closed;

        assert_eq!(manager.cleanup_closed_connections(), 1);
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

        assert_eq!(
            connection.receive_data(1001, b"abc"),
            b"abc".to_vec()
        );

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

        assert_eq!(
            connection.receive_data(1001, b"abc"),
            b"abc".to_vec()
        );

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
        let fin_seq = connection.begin_close().unwrap();

        assert!(connection.acknowledge_fin(fin_seq.wrapping_add(1)));
        assert_eq!(connection.state, TcpState::FinWait2);
    }
}