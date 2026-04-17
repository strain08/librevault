use std::path::{Path, PathBuf};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use tracing::warn;

/// Handles both hardcoded and user-defined ignore patterns for a bucket.
#[derive(Debug)]
pub struct Ignorer {
    root: PathBuf,
    gitignore: Gitignore,
}

impl Ignorer {
    /// Create a new ignorer for the given bucket root.
    ///
    /// Loads `.librevaultignore` if it exists.
    pub fn new(root: &Path) -> Self {
        let mut builder = GitignoreBuilder::new(root);
        let ignore_file = root.join(".librevaultignore");
        if ignore_file.exists() {
            if let Some(err) = builder.add(&ignore_file) {
                warn!("Error loading .librevaultignore: {}", err);
            }
        }
        Self {
            root: root.to_path_buf(),
            gitignore: builder.build().unwrap_or_else(|_| Gitignore::empty()),
        }
    }

    /// Return `true` if `path` matches an ignore pattern.
    ///
    /// Always ignores `.librevault/` (hardcoded).
    /// `is_dir` should be `true` if `path` is a directory; this affects
    /// how some gitignore patterns match.
    pub fn is_ignored(&self, path: &Path, is_dir: bool) -> bool {
        // 1. Hardcoded exclusion: .librevault/
        // We check if the path is inside the metadata directory.
        if let Ok(rel) = path.strip_prefix(&self.root) {
            if rel.starts_with(".librevault") {
                return true;
            }
            
            // 2. .librevaultignore patterns
            return self.gitignore.matched(rel, is_dir).is_ignore();
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_hardcoded_ignore() {
        let tmp = TempDir::new().unwrap();
        let ignorer = Ignorer::new(tmp.path());
        
        let meta_dir = tmp.path().join(".librevault");
        let meta_file = meta_dir.join("index.rdb");
        
        assert!(ignorer.is_ignored(&meta_dir, true));
        assert!(ignorer.is_ignored(&meta_file, false));
        
        let normal_file = tmp.path().join("normal.txt");
        assert!(!ignorer.is_ignored(&normal_file, false));
    }

    #[test]
    fn test_librevaultignore() {
        let tmp = TempDir::new().unwrap();
        let ignore_path = tmp.path().join(".librevaultignore");
        fs::write(ignore_path, "ignored.txt\ntemp_*/\n*.log").unwrap();
        
        let ignorer = Ignorer::new(tmp.path());
        
        assert!(ignorer.is_ignored(&tmp.path().join("ignored.txt"), false));
        assert!(ignorer.is_ignored(&tmp.path().join("temp_dir"), true));
        assert!(ignorer.is_ignored(&tmp.path().join("error.log"), false));
        
        assert!(!ignorer.is_ignored(&tmp.path().join("normal.txt"), false));
        assert!(!ignorer.is_ignored(&tmp.path().join("temp_file"), false));
    }
}
