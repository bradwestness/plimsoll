# Example Apps

Each app runs from the repository root. Run `cargo run -p cargo-plimsoll -- plimsoll verify examples` to verify all examples. Pass an individual directory, such as `examples/beacon`, to verify one app.

| App | Profile capabilities to explore |
| --- | --- |
| Beacon | `Overflow: bv` models a 16-bit wire format. Contracts check that fields fit and that updating flags preserves every other bit. [Run Beacon](https://github.com/bradwestness/plimsoll/tree/main/examples/beacon) |
| Trendline | `Pointer width: portable` verifies slice indices at 32 and 64 bits. `// @invariant:` and `forall` prove where an out-of-range value first occurs and how peak ties are resolved. `#### Fuzz` exercises signed buffers. [Run Trendline](https://github.com/bradwestness/plimsoll/tree/main/examples/trendline) |
| Greenhouse | The service calls a pure sibling module for cooldown decisions and accepts only database and clock effects through a host trait. `#### Scenario:` checks record preservation, independent zones, and exact cooldown boundaries. [Run Greenhouse](https://github.com/bradwestness/plimsoll/tree/main/examples/greenhouse) |
| Harbor Checkout | Layered checkout with trait interface binding, a lifecycle state machine, scenarios, and seeded simulation. [Explore Harbor](https://github.com/bradwestness/plimsoll/tree/main/examples/harbor) |
| mini-redis | A pure RESP frame parser, connection state machine, and store with quotas and expiration. [Explore mini-redis](https://github.com/bradwestness/plimsoll/tree/main/examples/mini-redis) |
