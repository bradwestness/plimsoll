# harbor/server

Thin HTTP/1.1 server adapter crate governed by a monotonic capability and dependency ceiling.

## Permissions
- Only: `alloc, io, net, db, fs, http, clock, rng`

## Limits
- Overflow: checked
- Panic: forbid

## Dependencies
- `harbor-core`: `pure`
- `harbor-service`: `alloc, db, fs, http, clock, rng, io`
