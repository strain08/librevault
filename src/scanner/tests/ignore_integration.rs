use std::fs;
use std::path::PathBuf;
use std::time::Duration;
use tempfile::TempDir;
use tokio::time::sleep;

use scanner::bucket::{spawn_bucket, BucketConfig};
use scanner::indexer::preset::IndexerPreset;
use scanner::archive::ArchivePolicy;
use librevault_core::path::PointerPath;

#[tokio::test]
async fn test_ignore_integration() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    
    // 1. Setup bucket with ignore file
    let ignore_path = root.join(".librevaultignore");
    fs::write(&ignore_path, "ignored.txt\n*.log").unwrap();
    
    fs::write(root.join("normal.txt"), "normal content").unwrap();
    fs::write(root.join("ignored.txt"), "ignored content").unwrap();
    fs::write(root.join("test.log"), "log content").unwrap();
    
    let config = BucketConfig {
        archive_policy: ArchivePolicy::NoArchive,
        indexer_preset: IndexerPreset::Speed,
    };
    
    let handle = spawn_bucket(root.clone(), config, None, None).await;
    
    // 2. Trigger ReindexAll
    handle.reindex_all().await;
    
    // Wait for indexing to complete (approximate)
    sleep(Duration::from_millis(2000)).await;
    
    // 3. Verify what's in the index
    // We check .librevault/index.rdb directly using RocksDB if we could, 
    // but here we can check the SQLite path_index.
    let sqlite_path = root.join(".librevault").join("state.db3");
    let url = format!("sqlite:{}", sqlite_path.to_str().unwrap());
    let db = sea_orm::Database::connect(url).await.unwrap();
    
    use sea_orm::{EntityTrait, PaginatorTrait};
    use scanner::sqlentity::path_index;
    
    let count = path_index::Entity::find().count(&db).await.unwrap();
    // Expected: .librevaultignore, normal.txt
    // ignored.txt and test.log should be skipped.
    assert_eq!(count, 2, "Only 2 files should be indexed (including .librevaultignore)");
    
    let normal_pp = PointerPath::from_path(root.join("normal.txt"), &root, true).unwrap().into_vec();
    let normal_indexed = path_index::Entity::find_by_id(normal_pp.clone()).one(&db).await.unwrap();
    assert!(normal_indexed.is_some(), "normal.txt should be indexed");
    
    let ignored_pp = PointerPath::from_path(root.join("ignored.txt"), &root, true).unwrap().into_vec();
    let ignored_indexed = path_index::Entity::find_by_id(ignored_pp).one(&db).await.unwrap();
    assert!(ignored_indexed.is_none(), "ignored.txt should NOT be indexed");

    // 4. Test Watcher with Ignore
    // Create a new ignored file
    fs::write(root.join("new_ignored.log"), "more logs").unwrap();
    sleep(Duration::from_millis(2000)).await; // Wait for debounce and indexing
    
    let count_after_watcher = path_index::Entity::find().count(&db).await.unwrap();
    assert_eq!(count_after_watcher, 2, "Watcher should have ignored new_ignored.log");
    
    // 5. Test Dynamic Reload
    // Update .librevaultignore to ignore normal.txt too
    fs::write(&ignore_path, "ignored.txt\n*.log\nnormal.txt").unwrap();
    sleep(Duration::from_millis(500)).await; // Wait for reload
    
    // Modify normal.txt - it should now be ignored for new indexing tasks
    fs::write(root.join("normal.txt"), "modified normal content").unwrap();
    sleep(Duration::from_millis(2000)).await;
    
    let normal_record = path_index::Entity::find_by_id(normal_pp).one(&db).await.unwrap().unwrap();
    // Check mtime hasn't updated to the new modification (approximate check)
    // Actually, mtime_unchanged would return false, but process_ready_change returns early due to ignorer.
    // We'd need to check if the Snapshot count or ObjectMetadata has changed.
    // For simplicity, let's just check the path_index record hasn't changed its mtime if we can.
    
    let metadata = fs::metadata(root.join("normal.txt")).unwrap();
    let current_mtime = filetime::FileTime::from_last_modification_time(&metadata).unix_seconds() * 1_000_000_000;
    
    assert_ne!(normal_record.mtime_ns, current_mtime, "path_index should NOT have been updated for now-ignored normal.txt");
}
