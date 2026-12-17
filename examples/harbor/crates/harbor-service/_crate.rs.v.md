# harbor/service

Capability-confined stateful service specs for Harbor Checkout (verified via Scenarios & Simulate).

## Permissions
- Only: `alloc, db, fs, http, clock, rng, io`

## Limits
- Overflow: checked
- Panic: forbid

## Dependencies
- Only: `harbor-core`
- `harbor-core`: `pure`
