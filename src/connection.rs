
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use tokio::sync::mpsc;

use crate::sending::SendEvent;

// Identifies one TCP connection by its four-tuple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectionKey {
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
}

// Connection states needed for the passive handshake milestone.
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

// Information and sender channel associated with one connection.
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

    // Used to send data or ACK events to this connection's sender task.
    pub event_tx: Option<mpsc::Sender<SendEvent>>,
    pub initiated_locally: bool,
    pub fin_seq: Option<u32>,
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
        }
    }
    // Create a connection when we initiate the handshake
    pub fn new_active(key: ConnectionKey, local_isn: u32) -> Self {
        Self {
            key,
            client_isn: 0,
            server_isn: local_isn,
            initiated_locally: true,
            peer_window: 0,
            rcv_nxt: 0,
            snd_nxt: local_isn.wrapping_add(1),
            receive_window: 65535,
            state: TcpState::SynSent,
            socket_id: None,
            fin_seq: None,
            event_tx: None,
        }
    }

    // Handle a SYN-ACK received after our SYN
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

    // Called when our program initiates a close
    // FIN consumes one sequence number.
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

    // Process acknowledgment of our FIN
    pub fn acknowledge_fin(&mut self, ack: u32) -> bool {
        if self.fin_seq.map(|seq| seq.wrapping_add(1)) != Some(ack) {
            return false;
        }

        self.state = match self.state {
            TcpState::FinWait1 => TcpState::FinWait2,
            TcpState::Closing => TcpState::TimeWait,
            TcpState::LastAck => TcpState::Closed,
            _ => return false,
        };

        true
    }

    // Process an incoming FIN
    pub fn receive_fin(&mut self, seq: u32) -> bool {
        if seq != self.rcv_nxt {
            return false;
        }

        self.state = match self.state {
            TcpState::Established => TcpState::CloseWait,
            TcpState::FinWait1 => TcpState::Closing,
            TcpState::FinWait2 => TcpState::TimeWait,
            _ => return false,
        };

        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        true
    }
}

// Manages listening ports and individual TCP connections separately.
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

    // Register a listening port.
    pub fn register_listener(&mut self, port: u16) -> bool {
        if port == 0 || self.connections.keys().any(|key| key.local_port == port)
        {
            return false;
        }
        self.listeners.insert(port)
    }

    // Check whether a port is listening for incoming connections.
    pub fn is_listening(&self, port: u16) -> bool {
        self.listeners.contains(&port)
    }

    // Find a connection using its complete four-tuple.
    pub fn get_connection(
        &self,
        key: &ConnectionKey,
    ) -> Option<&Connection> {
        self.connections.get(key)
    }

    // Find a mutable connection using its four-tuple.
    pub fn get_connection_mut(
        &mut self,
        key: &ConnectionKey,
    ) -> Option<&mut Connection> {
        self.connections.get_mut(key)
    }

    // Register a connection after receiving its initial SYN.
    pub fn insert_pending(&mut self, connection: Connection) -> bool {
        if !self.is_listening(connection.key.local_port) {
            return false;
        }

        if self.connections.contains_key(&connection.key) {
            return false;
        }

        self.connections.insert(connection.key, connection);
        true
    }

    // Mark a handshake as established and attach its sender channel.
    // The caller must validate the final ACK before calling this method.
    // Returns the socket ID assigned to the connection.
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

    // Find an established connection by its REPL socket ID.
    pub fn get_by_socket_id(
        &self,
        socket_id: u32,
    ) -> Option<&Connection> {
        self.connections.values().find(|connection| {
            connection.socket_id == Some(socket_id)
                && connection.state == TcpState::Established
        })
    }

    // Remove a connection by its four-tuple.
    pub fn remove_connection(
        &mut self,
        key: &ConnectionKey,
    ) -> Option<Connection> {
        self.connections.remove(key)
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
        Connection::new_pending(
            key,
            1000,
            2000,
            65535,
        )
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
        assert!(manager.get_connection(&first_key).is_some());
        assert!(manager.get_connection(&second_key).is_some());
    }

    #[test]
    fn duplicate_four_tuple_is_rejected() {
        let mut manager = TcpManager::new();
        assert!(manager.register_listener(8080));

        let key = make_key(50000);

        assert!(manager.insert_pending(make_connection(key)));
        assert!(!manager.insert_pending(make_connection(key)));
        assert_eq!(manager.connections.len(), 1);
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

        let first_socket = manager
            .establish(&first_key, first_tx)
            .expect("first connection should establish");

        let second_socket = manager
            .establish(&second_key, second_tx)
            .expect("second connection should establish");

        assert_ne!(first_socket, second_socket);
        assert_eq!(
            manager.get_by_socket_id(first_socket).unwrap().key,
            first_key
        );
        assert_eq!(
            manager.get_by_socket_id(second_socket).unwrap().key,
            second_key
        );
    }

    #[test]
    fn listener_registration_rejects_port_zero_and_duplicates() {
        let mut manager = TcpManager::new();

        assert!(!manager.register_listener(0));
        assert!(manager.register_listener(8080));
        assert!(!manager.register_listener(8080));
        assert!(manager.is_listening(8080));
    }
}

