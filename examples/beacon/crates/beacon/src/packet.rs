//! Encoding, decoding and in-place flag replacement for Beacon words.

const MAX_CHANNEL: u16 = 15;
const MAX_SAMPLE: u16 = 1023;
const MAX_FLAGS: u16 = 3;
const CHANNEL_SHIFT: u16 = 12;
const SAMPLE_SHIFT: u16 = 2;

/// Decoded fields from one telemetry word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// Sensor channel (0–15).
    pub channel: u16,
    /// Raw 10-bit sample (0–1023).
    pub sample: u16,
    /// Two status bits (0–3).
    pub flags: u16,
}

/// Packs fields into a word, or returns `None` if any field is too large.
pub fn encode(channel: u16, sample: u16, flags: u16) -> Option<u16> {
    if channel > MAX_CHANNEL || sample > MAX_SAMPLE || flags > MAX_FLAGS {
        return None;
    }
    Some((channel << CHANNEL_SHIFT) | (sample << SAMPLE_SHIFT) | flags)
}

/// Unpacks any 16-bit telemetry word.
pub fn decode(word: u16) -> Reading {
    Reading {
        channel: word >> CHANNEL_SHIFT,
        sample: (word >> SAMPLE_SHIFT) & MAX_SAMPLE,
        flags: word & MAX_FLAGS,
    }
}

/// Replaces the two status bits while preserving the channel and sample.
pub fn replace_flags(word: u16, flags: u16) -> Option<u16> {
    if flags > MAX_FLAGS {
        return None;
    }
    Some((word & !MAX_FLAGS) | flags)
}

#[cfg(test)]
mod tests {
    use super::{Reading, decode, encode, replace_flags};

    #[test]
    fn every_wire_word_round_trips_with_each_flag_setting() {
        for word in 0..=u16::MAX {
            let Reading {
                channel,
                sample,
                flags,
            } = decode(word);
            assert_eq!(encode(channel, sample, flags), Some(word));
            for replacement in 0..=3 {
                assert_eq!(
                    replace_flags(word, replacement),
                    encode(channel, sample, replacement)
                );
            }
        }
    }
}
