//! Closed-world 6-state order lifecycle FSM paired with `lifecycle.rs.v.md`.

/// Valid Harbor order lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderState {
    /// Order quote created, not yet authorized.
    Draft,
    /// Funds reserved at payment gateway.
    Authorized,
    /// Payment captured.
    Paid,
    /// Order fulfilled and shipped (terminal).
    Fulfilled,
    /// Order cancelled before capture (terminal).
    Cancelled,
    /// Captured payment refunded (terminal).
    Refunded,
}

/// Lifecycle transition events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderEvent {
    /// Reserve funds.
    Authorize,
    /// Capture authorized payment.
    Capture,
    /// Mark paid order fulfilled.
    Fulfill,
    /// Cancel uncaptured order.
    Cancel,
    /// Refund captured order.
    Refund,
}

/// Transitions `(state, event)` strictly according to the Mermaid `stateDiagram-v2` FSM.
pub fn transition(state: OrderState, event: OrderEvent) -> Option<OrderState> {
    match (state, event) {
        (OrderState::Draft, OrderEvent::Authorize) => Some(OrderState::Authorized),
        (OrderState::Draft | OrderState::Authorized, OrderEvent::Cancel) => {
            Some(OrderState::Cancelled)
        }
        (OrderState::Authorized, OrderEvent::Capture) => Some(OrderState::Paid),
        (OrderState::Paid, OrderEvent::Fulfill) => Some(OrderState::Fulfilled),
        (OrderState::Paid, OrderEvent::Refund) => Some(OrderState::Refunded),
        _ => None,
    }
}

/// Returns `true` iff `state` is terminal (`Fulfilled`, `Cancelled`, or `Refunded`).
pub fn is_terminal(state: OrderState) -> bool {
    matches!(
        state,
        OrderState::Fulfilled | OrderState::Cancelled | OrderState::Refunded
    )
}
