# trendline/scan

Analyze time-ordered signed readings. Induction covers arbitrary slice lengths, and slice lengths serve as the sentinel for a missing index.

## Behavior

### `first_outside_band(samples: &[i32], low: i32, high: i32) -> usize`

Returns the first index outside the inclusive band, or the length if every reading is within the band. An inverted band admits no readings.

- Returns `result <= len(samples)`
- Returns `forall(i, 0, result, low <= load(samples, i) and load(samples, i) <= high)`
- Returns `result < len(samples) implies (load(samples, result) < low or load(samples, result) > high)`

| samples | low | high | returns |
| --- | --- | --- | --- |
| &[] | -5 | 5 | 0 |
| &[-5, 0, 5] | -5 | 5 | 3 |
| &[-5, 6, -9] | -5 | 5 | 1 |
| &[1, 0] | 5 | -5 | 0 |

### `peak_index(samples: &[i32]) -> usize`

Returns the index of the highest reading, breaking ties in favor of the earliest occurrence. For empty input it returns the length (zero).

- When `len(samples) == 0`, returns `result == 0`
- When `len(samples) > 0`, returns `result < len(samples)`
- Returns `len(samples) > 0 implies forall(i, 0, len(samples), load(samples, i) <= load(samples, result))`
- Returns `forall(i, 0, result, load(samples, i) < load(samples, result))`

| samples | returns |
| --- | --- |
| &[] | 0 |
| &[-5, -2, -2, -3] | 1 |
| &[9, 4, 3] | 0 |
| &[-2147483648, 0, 2147483647] | 2 |

#### Fuzz (80 runs, `samples`: buf(0..=256, -20..=20))
- `samples.get(result) == samples.iter().max()`
- `is_empty(samples) or samples.iter().position(|reading| *reading == samples[result]) == Some(result)`
