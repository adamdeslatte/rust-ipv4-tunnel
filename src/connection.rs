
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
