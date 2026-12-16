//! Verified Redis connection state machine paired with `connection.rs.v.md`.

/// Protocol mode of a client TCP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    /// Normal request/response mode.
    Ready,
    /// Active Pub/Sub subscription mode.
    Subscribed,
    /// Queuing commands inside a `MULTI` transaction.
    InMulti,
    /// Connection closed.
    Closed,
}

/// Lifecycle transition event on a client connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnEvent {
    /// Enter Pub/Sub mode (`SUBSCRIBE`).
    Subscribe,
    /// Exit Pub/Sub mode (`UNSUBSCRIBE` last channel).
    Unsubscribe,
    /// Begin transaction (`MULTI`).
    Multi,
    /// Commit transaction (`EXEC`).
    Exec,
    /// Abort transaction (`DISCARD`).
    Discard,
    /// Terminate connection (`QUIT`).
    Quit,
}

/// Computes the next connection state under the closed-world protocol FSM.
pub fn transition(current: ConnState, event: ConnEvent) -> Option<ConnState> {
    match (current, event) {
        (ConnState::Ready, ConnEvent::Subscribe) => Some(ConnState::Subscribed),
        (ConnState::Ready, ConnEvent::Multi) => Some(ConnState::InMulti),
        (ConnState::Subscribed, ConnEvent::Unsubscribe)
        | (ConnState::InMulti, ConnEvent::Exec | ConnEvent::Discard) => Some(ConnState::Ready),
        (ConnState::Ready | ConnState::Subscribed | ConnState::InMulti, ConnEvent::Quit) => {
            Some(ConnState::Closed)
        }
        _ => None,
    }
}
