# plimsoll_site

Pure-Terrane **Slipform** + **Tarmac** static site generator for
**[`plimsoll.westness.cc`](https://plimsoll.westness.cc/)**.
Compiles verified Tarmac templates (`views/index.trn.html`, `views/sitemap.trn.xml`), emits the
strict-CSP browser Wasm bootloader (`terrane.boot.mjs`) via
`ext/browser/bridge::boot_module_js()`, and copies static site assets (`styles.css`, `robots.txt`)
into `<out_dir>`.

## Permissions
- Only: `alloc, io, fs, dom`

## Dependencies
- `std` (allow: `alloc, io, fs`)
- `ext/browser` (allow: `alloc, dom`)

## Entrypoint
- `main`

## Limits
- Wasm size: <= 512 KB
- Memory: <= 16 MB
- Fuel: <= 200,000,000
- Overflow: checked
