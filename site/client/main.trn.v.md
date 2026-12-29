# plimsoll_site_client/main

Pure-Terrane browser WebAssembly controller (`Only: alloc, dom`) for `plimsoll.westness.cc`.
Replaces all inline page JavaScript (`#theme-toggle`, `#copy-install`, and `.hero-logo` fallback)
with a single Z3-verified `.wasm` module mounted by `terrane.boot.mjs`.

## Permissions
- Only: `alloc, dom`

## Dependencies
- `std/core` (allow: `pure`)
- `std/alloc` (allow: `alloc`)
- `ext/browser` (allow: `alloc, dom`)

## Limits
- Wasm size: <= 64 KB
- Memory: <= 2 MB
- Fuel: <= 1,000,000
- Overflow: checked

## Behavior

### `logo_fallback_src(current: bytes) -> bytes`

Returns `"assets/plimsoll.svg"` when `current` is not already the fallback SVG path, or `""`
otherwise to prevent infinite error-handler retry loops.

- Returns `len(result) == 0 or len(result) == 19`

| current | returns |
| --- | --- |
| "assets/logo.png" | "assets/plimsoll.svg" |
| "assets/plimsoll.svg" | "" |
| "" | "assets/plimsoll.svg" |

### `mount() -> unit`

Wires the system-aware `#theme-toggle` button (`localStorage` key `"theme"`), attaches the
`#copy-install` clipboard copy handler with 1600 ms `.copied` reset, and registers the
`.hero-logo` SVG fallback listener.

- Unchecked: `browser DOM event listeners and clipboard host FFI`
