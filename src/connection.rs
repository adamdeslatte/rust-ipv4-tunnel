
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
    SynReceived,
    Established,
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
        }
    }
}

// Manages listening ports and individual TCP connections separately.
#[derive(Debug, Default)]
pub struct TcpManager {
    pub listeners: HashSet<u16>,
    pub connections: HashMap<ConnectionKey, Connection>,

    next_socket_id: u32,
}

impl TcpManager {
    pub fn new() -> Self {
        Self {
            listeners: HashSet::new(),
            connections: HashMap::new(),
            next_socket_id: 1,
        }
    }

    // Register a listening port.
    pub fn register_listener(&mut self, port: u16) -> bool {
        port != 0 && self.listeners.insert(port)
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

