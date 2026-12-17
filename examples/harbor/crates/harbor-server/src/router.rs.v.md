# harbor/router

Pure HTTP method + path route classifier narrowing `harbor-server`'s crate ceiling down to `pure`.

## Permissions
- Only: `pure`

## Behavior

### `classify_route(method: &str, path: &str) -> Route`

Classifies an HTTP `(method, path)` pair into a closed [`Route`] enum using Z3-proved string predicates.

- When `method == "GET" and path == "/health"`, returns `result == Health`
- When `method == "POST" and path == "/quote"`, returns `result == Quote`
- When `method == "POST" and starts_with(path, "/checkout/")`, returns `result == Checkout`
- When `method == "POST" and starts_with(path, "/refund/")`, returns `result == Refund`
- When `method == "POST" and path == "/webhook"`, returns `result == Webhook`
- When `not (method == "GET" and path == "/health") and not (method == "POST" and path == "/quote") and not (method == "POST" and starts_with(path, "/checkout/")) and not (method == "POST" and starts_with(path, "/refund/")) and not (method == "POST" and path == "/webhook")`, returns `result == NotFound`

| method | path | returns |
| --- | --- | --- |
| "GET" | "/health" | Route::Health |
| "POST" | "/quote" | Route::Quote |
| "POST" | "/checkout/ord_1" | Route::Checkout |
| "POST" | "/refund/ord_1" | Route::Refund |
| "POST" | "/webhook" | Route::Webhook |
| "DELETE" | "/health" | Route::NotFound |
| "GET" | "/unknown" | Route::NotFound |

#### Fuzz (32 runs, `path`: ascii(0..=32))
- `classify_route("DELETE", path) == Route::NotFound`
