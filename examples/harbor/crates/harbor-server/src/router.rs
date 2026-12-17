//! Pure HTTP route classifier paired with `router.rs.v.md`.

/// Closed set of HTTP endpoints exposed by `harbor-server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// `GET /health`
    Health,
    /// `POST /quote`
    Quote,
    /// `POST /checkout/<order_id>`
    Checkout,
    /// `POST /refund/<order_id>`
    Refund,
    /// `POST /webhook`
    Webhook,
    /// Any unrecognized method/path combination.
    NotFound,
}

/// Classifies `(method, path)` into a [`Route`].
pub fn classify_route(method: &str, path: &str) -> Route {
    if method == "GET" && path == "/health" {
        Route::Health
    } else if method == "POST" && path == "/quote" {
        Route::Quote
    } else if method == "POST" && path.starts_with("/checkout/") {
        Route::Checkout
    } else if method == "POST" && path.starts_with("/refund/") {
        Route::Refund
    } else if method == "POST" && path == "/webhook" {
        Route::Webhook
    } else {
        Route::NotFound
    }
}
