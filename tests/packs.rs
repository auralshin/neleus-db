//! Packs at the sizes a real store uses: the library is built here without
//! the smaller limits its unit tests run with.

use neleus_db::cas::CasStore;
use neleus_db::hash::hash_blob;
use tempfile::TempDir;

#[test]
fn a_reopened_store_reads_a_large_pack_on_disk_then_loaded() {
    let tmp = TempDir::new().unwrap();
    let writer = CasStore::new(tmp.path().join("cas"));
    writer.ensure_dir().unwrap();
    let items: Vec<_> = (0..5000)
        .map(|i| {
            let bytes = format!("object {i}").into_bytes();
            (hash_blob(&bytes), bytes)
        })
        .collect();
    writer.put_many(items.clone()).unwrap();
    assert_eq!(
        neleus_db::packstore::list_packs(writer.root())
            .unwrap()
            .len(),
        1
    );

    // One pack of 5,000: searched on disk at first, loaded well before the end.
    let reader = CasStore::new(writer.root());
    assert!(!reader.exists(hash_blob(b"absent")));
    for (hash, bytes) in &items {
        assert_eq!(&reader.get(*hash).unwrap(), bytes);
    }
    assert!(!reader.exists(hash_blob(b"absent")));

    // A second reader, still searching, follows an erasure of the pack.
    let late = CasStore::new(writer.root());
    assert!(late.exists(items[7].0) && late.exists(items[8].0));
    writer.shred_many(&[items[7].0], true).unwrap();
    assert!(!late.exists(items[7].0));
    assert_eq!(late.get(items[8].0).unwrap(), items[8].1);
}
