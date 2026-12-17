//! Pure HTTP route classifier paired with `router.rs.v.md`.

use harbor_core::wire::{is_safe_order_id, is_supported_currency};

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

/// Validates a checkout target `(order_id, currency)` via cross-crate verified pure validators.
pub fn is_valid_checkout_target(order_id: &str, currency: &str) -> bool {
    is_safe_order_id(order_id) && is_supported_currency(currency)
}
