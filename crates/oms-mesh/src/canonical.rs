//! The one encoding of everything that is signed or hashed.
//!
//! Each value starts with a domain that says what it is, so a signature for one purpose is worth
//! nothing for another. Each field starts with its length, so no two lists of fields have the same
//! bytes.

use sha2::{Digest, Sha256};

/// Separates the values of this version of the protocol from all others.
const VERSION: &str = "oms-mesh/v1";

#[derive(Debug, Clone)]
pub(crate) struct Canonical(Vec<u8>);

impl Canonical {
    pub(crate) fn new(domain: &'static str) -> Self {
        Self(Vec::with_capacity(256)).text(VERSION).text(domain)
    }

    pub(crate) fn bytes(mut self, value: &[u8]) -> Self {
        self.0.extend_from_slice(&length(value.len()));
        self.0.extend_from_slice(value);
        self
    }

    pub(crate) fn text(self, value: &str) -> Self {
        self.bytes(value.as_bytes())
    }

    /// Adds a value as its text.
    pub(crate) fn display(self, value: &impl ToString) -> Self {
        self.text(&value.to_string())
    }

    pub(crate) fn number(self, value: u64) -> Self {
        self.bytes(&value.to_be_bytes())
    }

    /// Adds a value that can be missing. A missing one differs from an empty one.
    pub(crate) fn optional(self, value: Option<&str>) -> Self {
        match value {
            Some(text) => self.number(1).text(text),
            None => self.number(0),
        }
    }

    pub(crate) fn list<T: ToString>(self, items: &[T]) -> Self {
        let start = self.bytes(&length(items.len()));
        items.iter().fold(start, Self::display)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }
}

impl Drop for Canonical {
    /// Some inputs of [`Self::digest`] are secrets.
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// A length of memory always fits in 64 bits.
fn length(len: usize) -> [u8; 8] {
    u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moving_a_byte_between_fields_or_changing_the_domain_changes_the_bytes() {
        let split =
            |left: &str, right: &str| Canonical::new("test").text(left).text(right).digest();
        assert_eq!(split("ab", "c"), split("ab", "c"));
        assert_ne!(split("ab", "c"), split("a", "bc"));
        assert_ne!(
            Canonical::new("one").text("a").digest(),
            Canonical::new("two").text("a").digest()
        );
        assert_ne!(
            Canonical::new("test").optional(None).digest(),
            Canonical::new("test").optional(Some("")).digest()
        );
    }
}
