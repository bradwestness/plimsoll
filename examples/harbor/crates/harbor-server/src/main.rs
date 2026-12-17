//! Thin HTTP/1.1 server adapter over Plimsoll-verified [`harbor_core`], [`harbor_shell`],
//! and [`router`].

mod host;
mod router;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};

use harbor_core::lifecycle::{OrderEvent, OrderState, is_terminal, transition};
use harbor_core::money::{Discount, build_invoice};
use harbor_core::wire::{is_safe_order_id, is_supported_currency, is_valid_webhook_frame};
use harbor_shell::checkout::{checkout_order, refund_order};
use harbor_shell::retry::schedule_retry;

use crate::host::InMemoryHarborHost;
use crate::router::{Route, classify_route};

#[cfg(test)]
plimsoll::spec_tests!("src/router.rs.v.md", crate::router);

/// Dispatches one HTTP request `(method, path, body)` through verified core & shell modules.
pub fn handle_http_request(
    host: &mut InMemoryHarborHost,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, String) {
    match classify_route(method, path) {
        Route::Health => (200, "{\"status\":\"ok\"}".to_string()),
        Route::Quote => handle_quote(host, body),
        Route::Checkout => {
            let order_id = path.strip_prefix("/checkout/").unwrap_or("");
            if !is_safe_order_id(order_id) {
                return (400, "invalid order_id".to_string());
            }
            let reply = checkout_order(host, order_id);
            if reply.starts_with("gateway_error:") {
                let delay = schedule_retry(host, order_id, 5);
                return (503, format!("{reply}:retry_ms={delay}"));
            }
            if reply.starts_with("paid:") {
                (200, reply)
            } else {
                (409, reply)
            }
        }
        Route::Refund => {
            let order_id = path.strip_prefix("/refund/").unwrap_or("");
            if !is_safe_order_id(order_id) {
                return (400, "invalid order_id".to_string());
            }
            let reply = refund_order(host, order_id);
            if reply.starts_with("refunded:") {
                (200, reply)
            } else {
                (409, reply)
            }
        }
        Route::Webhook => {
            if is_valid_webhook_frame(body) {
                (202, "accepted".to_string())
            } else {
                (400, "invalid webhook frame".to_string())
            }
        }
        Route::NotFound => (404, "not found".to_string()),
    }
}

fn handle_quote(host: &mut InMemoryHarborHost, body: &[u8]) -> (u16, String) {
    // Minimal wire format: `<order_id> <subtotal_cents> <discount_pct> <tax_bps> <currency>`
    let text = String::from_utf8_lossy(body);
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() != 5 {
        return (
            400,
            "expected '<order_id> <subtotal_cents> <discount_pct> <tax_bps> <currency>'"
                .to_string(),
        );
    }
    let (order_id, sub_s, pct_s, tax_s, currency) =
        (parts[0], parts[1], parts[2], parts[3], parts[4]);
    if !is_safe_order_id(order_id) || !is_supported_currency(currency) {
        return (400, "invalid order_id or unsupported currency".to_string());
    }
    let (Ok(sub), Ok(pct), Ok(tax)) = (
        sub_s.parse::<u64>(),
        pct_s.parse::<u8>(),
        tax_s.parse::<u64>(),
    ) else {
        return (400, "invalid numeric pricing field".to_string());
    };
    let discount = if pct == 0 {
        Discount::None
    } else {
        Discount::Percent(pct)
    };
    let Ok(invoice) = build_invoice(sub, discount, tax) else {
        return (422, "pricing constraint rejected".to_string());
    };
    let Some(next) = transition(OrderState::Draft, OrderEvent::Authorize) else {
        return (500, "lifecycle error".to_string());
    };
    if is_terminal(next) {
        return (500, "unexpected terminal state".to_string());
    }
    host.seed_unpaid_order(order_id, invoice.total_cents, 900_000);
    (
        201,
        format!(
            "quoted:{order_id}:total={}:discount={}:tax={}",
            invoice.total_cents, invoice.discount_cents, invoice.tax_cents
        ),
    )
}

/// Serves one HTTP/1.1 connection over `stream`.
pub fn serve_once(stream: TcpStream, host: &mut InMemoryHarborHost) -> std::io::Result<()> {
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_len = 0usize;
    let mut header = String::new();
    loop {
        header.clear();
        let n = reader.read_line(&mut header)?;
        if n == 0 || header == "\r\n" || header == "\n" {
            break;
        }
        if let Some((k, v)) = header.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0).min(65_536);
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    let (status, resp_body) = handle_http_request(host, method, path, &body);
    let reason = match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    write!(
        writer,
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    )?;
    writer.flush()
}

fn main() -> std::io::Result<()> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let listener = TcpListener::bind(&addr)?;
    let mut host = InMemoryHarborHost::new(1_767_225_600_000, 1);
    eprintln!("harbor-server listening on http://{addr}");
    for stream in listener.incoming() {
        let stream = stream?;
        let _ = serve_once(stream, &mut host);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_roundtrip(addr: std::net::SocketAddr, req: &str) -> String {
        let mut client = TcpStream::connect(addr).expect("connect");
        client.write_all(req.as_bytes()).expect("write");
        let mut resp = String::new();
        client.read_to_string(&mut resp).expect("read");
        resp
    }

    #[test]
    fn full_stack_http_checkout_refund_and_webhook_flow() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let addr = listener.local_addr().expect("addr");

        let server = std::thread::spawn(move || {
            let mut host = InMemoryHarborHost::new(1_767_225_600_000, 42);
            for _ in 0..6 {
                let (stream, _) = listener.accept().expect("accept");
                serve_once(stream, &mut host).expect("serve");
            }
            host.audit_log().to_string()
        });

        let health = http_roundtrip(addr, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(health.starts_with("HTTP/1.1 200 OK"), "got: {health}");

        let quote_body = "ord_100 10000 10 1000 USD";
        let quote = http_roundtrip(
            addr,
            &format!(
                "POST /quote HTTP/1.1\r\nContent-Length: {}\r\n\r\n{quote_body}",
                quote_body.len()
            ),
        );
        assert!(quote.starts_with("HTTP/1.1 201 Created"), "got: {quote}");
        assert!(quote.contains("quoted:ord_100:total=9900:discount=1000:tax=900"));

        let checkout = http_roundtrip(
            addr,
            "POST /checkout/ord_100 HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(checkout.starts_with("HTTP/1.1 200 OK"), "got: {checkout}");
        assert!(checkout.ends_with("paid:ord_100:9900:USD"));

        let dup = http_roundtrip(
            addr,
            "POST /checkout/ord_100 HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(dup.starts_with("HTTP/1.1 409 Conflict"), "got: {dup}");
        assert!(dup.ends_with("already_paid:ord_100"));

        let refund = http_roundtrip(
            addr,
            "POST /refund/ord_100 HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(refund.starts_with("HTTP/1.1 200 OK"), "got: {refund}");
        assert!(refund.ends_with("refunded:ord_100:9900"));

        let webhook_body = "HRB1:PAID\r\n";
        let webhook = http_roundtrip(
            addr,
            &format!(
                "POST /webhook HTTP/1.1\r\nContent-Length: {}\r\n\r\n{webhook_body}",
                webhook_body.len()
            ),
        );
        assert!(
            webhook.starts_with("HTTP/1.1 202 Accepted"),
            "got: {webhook}"
        );

        let audit = server.join().expect("server thread");
        assert!(audit.contains("charged ord_100 9900 USD"));
        assert!(audit.contains("refunded ord_100 9900"));
    }
}
