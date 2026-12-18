//! Slice scans with inductive prefix invariants.

/// Finds the first reading outside `[low, high]`, or returns the slice length.
pub fn first_outside_band(samples: &[i32], low: i32, high: i32) -> usize {
    // @invariant: 0 <= i and i <= len(samples)
    // @invariant: forall(j, 0, i, low <= load(samples, j) and load(samples, j) <= high)
    for (i, &reading) in samples.iter().enumerate() {
        if reading < low || reading > high {
            return i;
        }
    }
    samples.len()
}

/// Finds the earliest maximum reading, or returns zero for an empty slice.
pub fn peak_index(samples: &[i32]) -> usize {
    if samples.is_empty() {
        return 0;
    }

    let mut best: usize = 0;
    // @invariant: 0 <= i and i <= len(samples)
    // @invariant: 0 <= best and best <= i and best < len(samples)
    // @invariant: forall(j, 0, i, load(samples, j) <= load(samples, best))
    // @invariant: forall(j, 0, best, load(samples, j) < load(samples, best))
    for (i, &reading) in samples.iter().enumerate() {
        if reading > samples[best] {
            best = i;
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::{first_outside_band, peak_index};

    #[test]
    fn finds_late_violations_and_breaks_late_peak_ties() {
        let mut samples = [0; 257];
        samples[192] = -51;
        samples[220] = 75;
        samples[256] = 75;
        assert_eq!(first_outside_band(&samples, -50, 50), 192);
        assert_eq!(peak_index(&samples), 220);
    }
}
