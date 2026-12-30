# plimsoll_site

Pure-Terrane **Slipform** + **Tarmac** static site generator for
**[`plimsoll.westness.cc`](https://plimsoll.westness.cc/)**.
Compiles verified Tarmac templates (`views/index.trn.html`, `views/sitemap.trn.xml`), verifies
internal links and `#anchor` fragments at build time via `ext/slipform/site_index::ssg_check_links`,
emits the strict-CSP browser Wasm bootloader (`terrane.boot.mjs`) via
`ext/browser/bridge::boot_module_js()`, copies static site assets (`styles.css`, `robots.txt`)
into `<out_dir>`, and supports zero-Node live-reload local preview (`--serve [--port <N>]`) via
`ext/slipform/serve::slipform_serve`.

## Permissions
- Only: `alloc, async, clock, fs, io, net, rng, dom`

## Dependencies
- `std` (allow: `alloc, async, clock, fs, io, net, rng`)
- `ext/slipform` (allow: `alloc, async, clock, fs, io, net, rng`)
- `ext/browser` (allow: `alloc, dom`)

## Entrypoint
- `main`

## Limits
- Wasm size: <= 768 KB
- Memory: <= 16 MB
- Fuel: <= 200,000,000
- Overflow: checked
