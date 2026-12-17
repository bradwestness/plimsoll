# harbor/lifecycle

Closed-world 6-state order fulfillment FSM verified exhaustively by Z3.

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `transition(state: OrderState, event: OrderEvent) -> Option<OrderState>`

Advances an order through its authorized lifecycle and rejects every omitted `(state, event)` pair.

| state | event | returns |
| --- | --- | --- |
| OrderState::Draft | OrderEvent::Authorize | Some(OrderState::Authorized) |
| OrderState::Authorized | OrderEvent::Capture | Some(OrderState::Paid) |
| OrderState::Paid | OrderEvent::Fulfill | Some(OrderState::Fulfilled) |
| OrderState::Paid | OrderEvent::Refund | Some(OrderState::Refunded) |
| OrderState::Draft | OrderEvent::Fulfill | None |
| OrderState::Refunded | OrderEvent::Capture | None |

### `is_terminal(state: OrderState) -> bool`

Returns `true` if and only if `state` is a terminal lifecycle state (`Fulfilled`, `Cancelled`, or `Refunded`).

- When `state == Fulfilled or state == Cancelled or state == Refunded`, returns `result == true`
- When `state == Draft or state == Authorized or state == Paid`, returns `result == false`

| state | returns |
| --- | --- |
| OrderState::Draft | false |
| OrderState::Paid | false |
| OrderState::Fulfilled | true |
| OrderState::Cancelled | true |
| OrderState::Refunded | true |

## State Machine
- Verify: `transition`
- Terminal check: `is_terminal`

```mermaid
stateDiagram-v2
    [*] --> Draft
    Draft --> Authorized : Authorize
    Draft --> Cancelled : Cancel
    Authorized --> Paid : Capture
    Authorized --> Cancelled : Cancel
    Paid --> Fulfilled : Fulfill
    Paid --> Refunded : Refund
    Fulfilled --> [*]
    Cancelled --> [*]
    Refunded --> [*]
```
