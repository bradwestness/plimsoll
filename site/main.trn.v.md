# plimsoll_site/main

Pure-Terrane static site builder CLI for `plimsoll.westness.cc`.
Renders `index.html` and `sitemap.xml` from compile-time verified Tarmac views
(`plimsoll_site/views/{index,sitemap}`), verifies internal links and `#anchor` targets at build
time via `ext/slipform/site_index::ssg_check_links`, writes `terrane.boot.mjs` from
`ext/browser/bridge::boot_module_js()`, copies `site/styles.css` and `site/robots.txt` into
`<out_dir>`, and supports `--serve [--port <N>]` zero-Node live-reload local preview via
`ext/slipform/serve::slipform_serve`.

## Permissions
- Only: `alloc, async, clock, fs, io, net, rng`

## Dependencies
- `std` (allow: `alloc, async, clock, fs, io, net, rng`)
- `ext/slipform` (allow: `alloc, async, clock, fs, io, net, rng`)
- `ext/browser` (allow: `alloc`)

## Limits
- Wasm size: <= 768 KB
- Memory: <= 16 MB
- Fuel: <= 200,000,000
- Overflow: checked

## Behavior

### `parse_port_or(s: bytes, def_port: int) -> int`

Parses an ASCII decimal TCP port in `1..=65535` from `s`, falling back to `def_port` (or `8080`
when `def_port` is out of range) on empty or invalid input.

- Returns `1 <= result <= 65535`

| s | def_port | returns |
| --- | --- | --- |
| "8080" | 8080 | 8080 |
| "3000" | 8080 | 3000 |
| "" | 8080 | 8080 |
| "99999" | 8080 | 8080 |
| "abc" | 8080 | 8080 |

### `main(args: string) -> int`

Runs the static site build targeting relative output directory `args` (defaulting to `"site-dist"`
when omitted) and audits rendered HTML links with `ext/slipform/site_index::ssg_check_links`.
Pass `--serve` (with optional `--port <N>`, default `8080`) to build and launch Slipform's
live-reload preview server on `127.0.0.1:<port>`. Returns `0` on success or `1` on broken links,
write/copy error, or bind failure.

- Returns `result == 0 or result == 1`
