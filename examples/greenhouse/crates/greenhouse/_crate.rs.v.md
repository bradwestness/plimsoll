# greenhouse/service

The watering service can read the clock and maintain a database of watering times. The command-line adapter owns terminal I/O.

## Permissions
- Only: `alloc, db, clock`

## Limits
- Overflow: checked
- Panic: forbid

## Dependencies
- Only: `greenhouse-policy`
- `greenhouse-policy`: `pure`
