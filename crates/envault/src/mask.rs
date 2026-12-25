use zeroize::Zeroizing;

use crate::ipc::Secret;

const MASK: &[u8] = b"***";
/// Shorter values, such as `true` or a port, would mask ordinary output.
const MIN_CHARACTERS: usize = 8;

pub fn maskable<'a>(values: impl Iterator<Item = &'a Secret>) -> Vec<Secret> {
    let mut long: Vec<_> = values
        .filter(|value| value.chars().count() >= MIN_CHARACTERS)
        .cloned()
        .collect();
    long.sort_by_key(|value| std::cmp::Reverse(value.len()));
    long
}

/// Replaces values in a stream, also when a value arrives in several reads.
pub struct Mask {
    /// Longest first, so that a value inside a longer one does not win.
    values: Vec<Secret>,
    /// The start of a possible value, held back until the next read decides.
    held: Zeroizing<Vec<u8>>,
}

impl Mask {
    pub fn new(values: Vec<Secret>) -> Self {
        Self {
            values,
            held: Zeroizing::default(),
        }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(bytes);
        self.take(false)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        self.take(true)
    }

    fn take(&mut self, finished: bool) -> Vec<u8> {
        let mut output = Vec::with_capacity(self.held.len());
        let mut at = 0;
        while at < self.held.len() {
            let rest = &self.held[at..];
            let may_grow = |value: &Secret| {
                value.len() > rest.len() && value.as_bytes().starts_with(rest) && !finished
            };
            if self.values.iter().any(may_grow) {
                break;
            }
            let found = self
                .values
                .iter()
                .find(|value| rest.starts_with(value.as_bytes()));
            match found {
                Some(value) => {
                    output.extend_from_slice(MASK);
                    at += value.len();
                }
                None => {
                    output.push(rest[0]);
                    at += 1;
                }
            }
        }
        self.held.drain(..at);
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masked(values: &[&str], reads: &[&str]) -> String {
        let values: Vec<_> = values
            .iter()
            .map(|v| Zeroizing::new(v.to_string()))
            .collect();
        let mut mask = Mask::new(maskable(values.iter()));
        let mut output = Vec::new();
        for read in reads {
            output.extend(mask.push(read.as_bytes()));
        }
        output.extend(mask.finish());
        String::from_utf8(output).unwrap()
    }

    #[test]
    fn masks_a_value_split_across_reads() {
        let values = ["sk_test_1", "sk_test_1234", "short"];
        assert_eq!(masked(&values, &["a sk_te", "st_", "1 b"]), "a *** b");
        assert_eq!(masked(&values, &["sk_test_1", "234."]), "***.");
        assert_eq!(masked(&values, &["sk_test_1"]), "***");
        assert_eq!(masked(&values, &["sk_test_", "x sk_"]), "sk_test_x sk_");
        assert_eq!(masked(&values, &["sk_sk_test_1 short"]), "sk_*** short");
    }
}
