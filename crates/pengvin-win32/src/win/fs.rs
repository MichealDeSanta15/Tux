//! Host paths as the title sees them. On Windows the host path already is a Windows path.

use std::path::Path;

pub fn host_to_win_path(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
