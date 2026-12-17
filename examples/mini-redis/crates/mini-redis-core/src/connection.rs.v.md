# mini_redis/connection

Closed-world Redis client connection lifecycle covering normal command mode, Pub/Sub subscription mode, and `MULTI`/`EXEC` transaction mode.

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## State Machine
- Verify: `transition`

```mermaid
stateDiagram-v2
    [*] --> Ready
    Ready --> Subscribed : Subscribe
    Subscribed --> Ready : Unsubscribe
    Ready --> InMulti : Multi
    InMulti --> Ready : Exec
    InMulti --> Ready : Discard
    Ready --> Closed : Quit
    Subscribed --> Closed : Quit
    InMulti --> Closed : Quit
    Closed --> [*]
```

## Behavior

### `transition(current: ConnState, event: ConnEvent) -> Option<ConnState>`

Returns `Some(next)` if and only if `(current, event)` is a permitted Redis connection transition.

| current | event | returns |
| --- | --- | --- |
| ConnState::Ready | ConnEvent::Subscribe | Some(ConnState::Subscribed) |
| ConnState::Subscribed | ConnEvent::Multi | None |
| ConnState::InMulti | ConnEvent::Exec | Some(ConnState::Ready) |
| ConnState::Closed | ConnEvent::Quit | None |
