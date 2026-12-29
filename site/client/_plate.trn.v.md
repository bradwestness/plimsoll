# plimsoll_site_client

Pure-Terrane, Z3-verified browser WebAssembly controller (`Only: alloc, dom`) powering
client-side interactivity on **`plimsoll.westness.cc`** via `ext/browser/{js,dom,ux,device}`
and `terrane.boot.mjs` — zero hand-written UI JavaScript:
- System-aware light/dark bridge watch lighting toggle (`#theme-toggle`, `localStorage` key
  `"theme"`) via `ext/browser/ux::mount_theme_toggle`
- One-click `cargo install cargo-plimsoll` clipboard copy button (`#copy-install` / `#install-cmd`)
  with timed `.copied` confirmation state
- Safe SVG logo fallback (`assets/plimsoll.svg`) if `.hero-logo` fails to load

## Permissions
- Only: `alloc, dom`

## Dependencies
- `std/core` (allow: `pure`)
- `std/alloc` (allow: `alloc`)
- `ext/browser` (allow: `alloc, dom`)

## Entrypoint
- `main::mount`

## Limits
- Wasm size: <= 64 KB
- Memory: <= 2 MB
- Fuel: <= 1,000,000
- Overflow: checked
