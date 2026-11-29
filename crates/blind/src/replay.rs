use std::collections::{BTreeSet, HashMap};

use crate::BlindError;

/// Nonces seen within the freshness window, bounded in all and per scope: when full of fresh
/// entries it refuses new requests instead of forgetting one, and one scope's share keeps its
/// requests from making every other tenant busy.
pub(crate) struct ReplayCache {
    seen: HashMap<[u8; 32], (i64, [u8; 32])>,
    by_expiry: BTreeSet<(i64, [u8; 32])>,
    per_scope: HashMap<[u8; 32], usize>,
    capacity: usize,
    scope_capacity: usize,
}

impl ReplayCache {
    pub(crate) fn new(capacity: usize, scope_capacity: usize) -> Self {
        Self {
            seen: HashMap::new(),
            by_expiry: BTreeSet::new(),
            per_scope: HashMap::new(),
            capacity,
            scope_capacity,
        }
    }

    pub(crate) fn check(
        &mut self,
        key: &[u8; 32],
        scope: &[u8; 32],
        now: i64,
    ) -> Result<(), BlindError> {
        while let Some(&(exp, k)) = self.by_expiry.first() {
            if exp >= now {
                break;
            }
            self.by_expiry.pop_first();
            if let Some((_, s)) = self.seen.remove(&k)
                && let Some(n) = self.per_scope.get_mut(&s)
            {
                *n -= 1;
                if *n == 0 {
                    self.per_scope.remove(&s);
                }
            }
        }
        if self.seen.contains_key(key) {
            return Err(BlindError::Replayed);
        }
        let used = self.per_scope.get(scope).copied().unwrap_or(0);
        if self.seen.len() >= self.capacity || used >= self.scope_capacity {
            return Err(BlindError::Busy);
        }
        Ok(())
    }

    pub(crate) fn insert(&mut self, key: [u8; 32], scope: [u8; 32], expires_at: i64) {
        if self.seen.insert(key, (expires_at, scope)).is_none() {
            self.by_expiry.insert((expires_at, key));
            *self.per_scope.entry(scope).or_insert(0) += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_repeats_until_expiry_and_never_evicts_fresh_entries() {
        let mut c = ReplayCache::new(2, 2);
        c.check(&[1; 32], &[0; 32], 0).unwrap();
        c.insert([1; 32], [0; 32], 10);
        assert_eq!(c.check(&[1; 32], &[0; 32], 5), Err(BlindError::Replayed));
        c.insert([2; 32], [9; 32], 10);
        assert_eq!(c.check(&[3; 32], &[8; 32], 5), Err(BlindError::Busy));
        c.check(&[1; 32], &[0; 32], 11).unwrap();
    }

    #[test]
    fn one_scope_cannot_take_the_whole_cache() {
        let mut c = ReplayCache::new(10, 1);
        c.insert([1; 32], [0; 32], 10);
        assert_eq!(c.check(&[2; 32], &[0; 32], 5), Err(BlindError::Busy));
        c.check(&[2; 32], &[1; 32], 5).unwrap();
    }
}
