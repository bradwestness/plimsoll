# beacon/packet

A Beacon word is an unsigned 16-bit telemetry record. Bits 15–12 hold a sensor channel, bits 11–2 hold a raw sample, and bits 1–0 hold status flags. All wire words are valid. Encoding or replacing fields rejects out-of-range values before any bits are discarded.

## Constants
- `MAX_CHANNEL = 15`
- `MAX_SAMPLE = 1023`
- `MAX_FLAGS = 3`
- `CHANNEL_STRIDE = 4096`
- `SAMPLE_STRIDE = 4`

## Behavior

### `encode(channel: u16, sample: u16, flags: u16) -> Option<u16>`

- When `channel > MAX_CHANNEL or sample > MAX_SAMPLE or flags > MAX_FLAGS`, returns `result is None`
- When `channel <= MAX_CHANNEL and sample <= MAX_SAMPLE and flags <= MAX_FLAGS`, returns `result is Some`
- Returns `(result is Some) implies unwrap(result) / CHANNEL_STRIDE == channel`
- Returns `(result is Some) implies (unwrap(result) % CHANNEL_STRIDE) / SAMPLE_STRIDE == sample`
- Returns `(result is Some) implies unwrap(result) % SAMPLE_STRIDE == flags`

| channel | sample | flags | returns |
| --- | --- | --- | --- |
| 0 | 0 | 0 | Some(0) |
| 2 | 512 | 1 | Some(10241) |
| 15 | 1023 | 3 | Some(65535) |
| 16 | 512 | 1 | None |
| 2 | 1024 | 1 | None |
| 2 | 512 | 4 | None |

### `decode(word: u16) -> Reading`

- Returns `result.channel == word / CHANNEL_STRIDE`
- Returns `result.sample == (word % CHANNEL_STRIDE) / SAMPLE_STRIDE`
- Returns `result.flags == word % SAMPLE_STRIDE`
- Returns `result.channel <= MAX_CHANNEL and result.sample <= MAX_SAMPLE and result.flags <= MAX_FLAGS`

| word | returns |
| --- | --- |
| 0 | Reading { channel: 0, sample: 0, flags: 0 } |
| 10241 | Reading { channel: 2, sample: 512, flags: 1 } |
| 65535 | Reading { channel: 15, sample: 1023, flags: 3 } |

### `replace_flags(word: u16, flags: u16) -> Option<u16>`

- When `flags > MAX_FLAGS`, returns `result is None`
- When `flags <= MAX_FLAGS`, returns `result is Some`
- Returns `(result is Some) implies unwrap(result) / SAMPLE_STRIDE == word / SAMPLE_STRIDE`
- Returns `(result is Some) implies unwrap(result) % SAMPLE_STRIDE == flags`

| word | flags | returns |
| --- | --- | --- |
| 10241 | 2 | Some(10242) |
| 65535 | 0 | Some(65532) |
| 65535 | 4 | None |
