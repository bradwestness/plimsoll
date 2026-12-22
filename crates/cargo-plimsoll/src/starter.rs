//! Starter VerifiedMark spec & implementation templates for `cargo plimsoll init --sample`.

pub(crate) const STARTER_SPEC: &str = "\
# verified/quota

Starter VerifiedMark Rust Profile (`verifiedmark-rust/0.5`) specification.

## Permissions
- Only: `pure`

## Limits
- Overflow: checked
- Panic: forbid

## Behavior

### `reserve(used: u64, requested: u64, limit: u64) -> Option<u64>`

Reserves `requested` units if and only if the new total stays at or below `limit`.

- Given `used <= limit`
- When `requested <= limit - used`, returns `result == Some(used + requested)`
- When `requested > limit - used`, returns `result == None`

| used | requested | limit | returns |
| --- | --- | --- | --- |
| 10 | 5 | 20 | Some(15) |
| 15 | 10 | 20 | None |
";

pub(crate) const STARTER_IMPL: &str = "\
//! Verified implementation paired with `quota.rs.v.md`.

/// Reserves `requested` units if and only if the new total stays at or below `limit`.
pub fn reserve(used: u64, requested: u64, limit: u64) -> Option<u64> {
    if requested <= limit - used {
        Some(used + requested)
    } else {
        None
    }
}
";
