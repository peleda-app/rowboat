//! The [`BlindStore`] conformance suite (feature `testing`).
//!
//! `testing::store(&store)` checks on an empty store: reads see the transaction's own writes and
//! deletes; a closure that fails applies nothing (also after writes); ranges are half-open,
//! ordered by bytes, bounded by their limit, empty for an empty or inverted interval, and merge
//! a transaction's pending writes and deletes; committed writes are seen by later reads; binary
//! keys and values (zero bytes, 0xff, empty values) round trip.

use crate::store::{BlindStore, StoreError};

fn put_all(store: &dyn BlindStore, rows: &[(&[u8], &[u8])]) {
    store
        .write(&mut |txn| {
            for (k, v) in rows {
                txn.put(k, v)?;
            }
            Ok(())
        })
        .expect("write");
}

fn get(store: &dyn BlindStore, key: &[u8]) -> Option<Vec<u8>> {
    let mut out = None;
    store
        .read(&mut |txn| {
            out = txn.get(key)?;
            Ok(())
        })
        .expect("read");
    out
}

fn range(store: &dyn BlindStore, from: &[u8], to: &[u8], limit: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    store
        .read(&mut |txn| {
            out = txn
                .range(from, to, limit)?
                .into_iter()
                .map(|(k, _)| k)
                .collect();
            Ok(())
        })
        .expect("read");
    out
}

/// Runs the suite on an empty store. Panics with a message naming the failed property.
pub fn store(store: &dyn BlindStore) {
    put_all(
        store,
        &[
            (b"a\x00", b""),
            (b"a\x01", b"\x00\xff"),
            (b"a\xff", b"x"),
            (b"b", b"y"),
        ],
    );
    assert_eq!(
        get(store, b"a\x01"),
        Some(b"\x00\xff".to_vec()),
        "binary values"
    );
    assert_eq!(get(store, b"a\x00"), Some(Vec::new()), "empty values");
    assert_eq!(get(store, b"zz"), None, "absent keys");
    assert_eq!(
        range(store, b"a", b"b", 10),
        vec![b"a\x00".to_vec(), b"a\x01".to_vec(), b"a\xff".to_vec()],
        "half-open, ordered ranges"
    );
    assert_eq!(
        range(store, b"a", b"b", 2).len(),
        2,
        "ranges respect the limit"
    );
    assert!(
        range(store, b"b", b"a", 10).is_empty(),
        "inverted ranges are empty"
    );
    assert!(
        range(store, b"b", b"b", 10).is_empty(),
        "empty ranges are empty"
    );

    let r = store.write(&mut |txn| {
        txn.put(b"c", b"1")?;
        txn.delete(b"b")?;
        Err(StoreError::Aborted)
    });
    assert!(r.is_err(), "a failed closure reports its error");
    assert_eq!(
        get(store, b"c"),
        None,
        "a failed transaction applies nothing"
    );
    assert_eq!(get(store, b"b"), Some(b"y".to_vec()), "nor its deletes");

    store
        .write(&mut |txn| {
            txn.put(b"a\x02", b"new")?;
            txn.delete(b"a\x01")?;
            assert_eq!(
                txn.get(b"a\x02")?,
                Some(b"new".to_vec()),
                "own writes are seen"
            );
            assert_eq!(txn.get(b"a\x01")?, None, "own deletes are seen");
            let keys: Vec<Vec<u8>> = txn
                .range(b"a", b"b", 10)?
                .into_iter()
                .map(|(k, _)| k)
                .collect();
            assert_eq!(
                keys,
                vec![b"a\x00".to_vec(), b"a\x02".to_vec(), b"a\xff".to_vec()],
                "ranges merge pending writes and deletes"
            );
            let first: Vec<Vec<u8>> = txn
                .range(b"a", b"b", 1)?
                .into_iter()
                .map(|(k, _)| k)
                .collect();
            assert_eq!(
                first,
                vec![b"a\x00".to_vec()],
                "merged ranges respect the limit"
            );
            txn.delete(b"never-there")?;
            Ok(())
        })
        .expect("write");
    assert_eq!(
        get(store, b"a\x02"),
        Some(b"new".to_vec()),
        "commits are durable"
    );
    assert_eq!(get(store, b"a\x01"), None, "committed deletes stay");

    store
        .write(&mut |txn| {
            for i in 0u16..300 {
                txn.put(&[b"m".as_slice(), &i.to_be_bytes()].concat(), &[1])?;
            }
            Ok(())
        })
        .expect("write");
    assert_eq!(
        range(store, b"m", b"n", 1000).len(),
        300,
        "many keys in one transaction"
    );
    let mid = range(
        store,
        &[b"m".as_slice(), &100u16.to_be_bytes()].concat(),
        b"n",
        1000,
    );
    assert_eq!(mid.len(), 200, "ranges start at their lower bound");
}
