# harbor/checkout

Stateful order checkout and refund workflows verified via multi-step `SimHost` scenarios.

## Permissions
- Only: `alloc, db, fs, http, clock, io`

## Behavior

### `checkout_order(host: &mut impl CheckoutHost, order_id: &str) -> String`

Charges an unpaid, unexpired order via the virtual payment gateway, persists `paid` status in `db`, writes a timestamped receipt to `fs`, and enforces idempotency on repeat calls.

#### Scenario: paying an unpaid order persists paid status, writes receipt, and rejects double-pay
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `db["order:ord_1"] = '{"status":"unpaid","cents":2500,"expires_ms":1767226500000}'`
- Given `fs["config/currency.txt"] = "USD"`
- Given `fs["receipts/ord_1.txt"] is absent`
- Given `http POST "https://pay.harbor.test/charge" -> 200 '{"tx":"tx_100"}'`
- When `checkout_order("ord_1")`
- Then `returns == "paid:ord_1:2500:USD"`
- Then `stdout == "charged ord_1 2500 USD\n"`
- Then `db["order:ord_1"] == '{"status":"paid","cents":2500,"expires_ms":1767226500000}'`
- Then `fs["receipts/ord_1.txt"] == "ord_1:2500:USD@1767225600000"`
- Then `http POST "https://pay.harbor.test/charge" was called with '{"order_id":"ord_1","cents":2500,"currency":"USD"}'`
- When `advance_clock(10m)`
- When `checkout_order("ord_1")`
- Then `returns == "already_paid:ord_1"`
- Then `stdout == "skip ord_1 already paid\n"`

#### Scenario: expired quote is rejected without calling the payment gateway
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `db["order:ord_2"] = '{"status":"unpaid","cents":1500,"expires_ms":1767226200000}'`
- Given `fs["config/currency.txt"] = "USD"`
- Given `http POST "https://pay.harbor.test/charge" -> 200 '{"tx":"tx_200"}'`
- When `advance_clock(30m)`
- When `checkout_order("ord_2")`
- Then `returns == "expired:ord_2"`
- Then `stdout contains "expired ord_2"`
- Then `db["order:ord_2"] == '{"status":"expired","cents":1500,"expires_ms":1767226200000}'`
- Then `fs["receipts/ord_2.txt"] is absent`
- Then `http POST "https://pay.harbor.test/charge" was not called`

#### Scenario: payment gateway timeout leaves order unpaid and receipt absent
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `db["order:ord_3"] = '{"status":"unpaid","cents":4000,"expires_ms":1767226500000}'`
- Given `fs["config/currency.txt"] = "EUR"`
- Given `http POST "https://pay.harbor.test/charge" -> timeout`
- When `checkout_order("ord_3")`
- Then `returns == "gateway_error:ord_3"`
- Then `stdout contains "timeout"`
- Then `db["order:ord_3"] == '{"status":"unpaid","cents":4000,"expires_ms":1767226500000}'`
- Then `fs["receipts/ord_3.txt"] is absent`
- Then `http POST "https://pay.harbor.test/charge" was called`

#### Scenario: unsafe order id is rejected via verified harbor-core before any I/O
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `http POST "https://pay.harbor.test/charge" -> 200 '{"tx":"tx_bad"}'`
- When `checkout_order("ord_../escape")`
- Then `returns == "invalid_order_id:ord_../escape"`
- Then `http POST "https://pay.harbor.test/charge" was not called`

### `refund_order(host: &mut impl CheckoutHost, order_id: &str) -> String`

Refunds a previously paid order via the payment gateway, marks it `refunded` in `db`, and removes its receipt file from `fs`.

#### Scenario: refunding a paid order removes receipt and rejects duplicate refund
- Given `clock = "2026-01-01T00:00:00Z"`
- Given `db["order:ord_9"] = '{"status":"paid","cents":3200,"expires_ms":1767226500000}'`
- Given `fs["receipts/ord_9.txt"] = "ord_9:3200:USD@1767225600000"`
- Given `http POST "https://pay.harbor.test/refund" -> 200 '{"refunded":true}'`
- When `refund_order("ord_9")`
- Then `returns == "refunded:ord_9:3200"`
- Then `stdout == "refunded ord_9 3200\n"`
- Then `db["order:ord_9"] == '{"status":"refunded","cents":3200,"expires_ms":1767226500000}'`
- Then `fs["receipts/ord_9.txt"] is absent`
- Then `http POST "https://pay.harbor.test/refund" was called with '{"order_id":"ord_9","cents":3200}'`
- When `refund_order("ord_9")`
- Then `returns == "not_refundable:ord_9"`
