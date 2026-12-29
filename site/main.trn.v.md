# plimsoll_site/main

Pure-Terrane static site builder CLI for `plimsoll.westness.cc`.
Renders `index.html` and `sitemap.xml` from compile-time verified Tarmac views
(`plimsoll_site/views/{index,sitemap}`), writes `terrane.boot.mjs` from
`ext/browser/bridge::boot_module_js()`, and copies `site/styles.css` and `site/robots.txt` into
`<out_dir>`.

## Permissions
- Only: `alloc, io, fs`

## Dependencies
- `std` (allow: `alloc, io, fs`)
- `ext/browser` (allow: `alloc`)

## Limits
- Wasm size: <= 512 KB
- Memory: <= 16 MB
- Fuel: <= 200,000,000
- Overflow: checked

## Behavior

### `main(args: string) -> int`

Runs the static site build targeting relative output directory `args` (defaulting to `"site-dist"`
when empty). Returns `0` on success or `1` if any output write or static asset copy fails.

- Returns `result == 0 or result == 1`
