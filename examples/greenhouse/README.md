# Greenhouse Watering Log

Greenhouse replays a timeline of watering checks and completed watering events. Each line contains a Unix timestamp in milliseconds, `check` or `water`, a case-sensitive zone name, and a cooldown in milliseconds. `check` reports eligibility. `water` records the timestamp only when the zone is due. The log file is the input of record, and each invocation starts its replay with an empty in-memory store.

```sh
cargo run -p greenhouse <<'EOF'
0 check herbs 60000
0 water herbs 60000
59999 water herbs 60000
59999 check seedlings 60000
60000 water herbs 60000
EOF
```

```text
0 herbs due
0 herbs recorded
59999 herbs waiting
59999 seedlings due
60000 herbs recorded
```

The [`watering.rs.v.md`](crates/greenhouse/src/watering.rs.v.md) scenarios run the service against a virtual database and clock to check idempotency within the cooldown, independent zones, corrupt records, and clock rollback. The service's dependency manifest audits [`greenhouse-policy`](crates/greenhouse-policy/_crate.rs.v.md) as pure. Its [`timing.rs.v.md`](crates/greenhouse-policy/src/timing.rs.v.md) contract proves the exact cooldown boundary and checks subtraction across the signed timestamp range.

```sh
cargo test -p greenhouse -p greenhouse-policy
cargo run -p cargo-plimsoll -- plimsoll verify examples/greenhouse
```
