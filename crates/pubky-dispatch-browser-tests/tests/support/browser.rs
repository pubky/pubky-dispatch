//! Headless Chrome with a profile of its own, and the page built for it.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tempfile::TempDir;

/// The folder with the page as `wasm-bindgen` wrote it. Without it, the tests are skipped.
const PAGE_DIR_ENV: &str = "PUBKY_DISPATCH_BROWSER_TEST_DIR";

/// The Chrome binary.
const CHROME_ENV: &str = "PUBKY_DISPATCH_TEST_CHROME";

/// The page's files and the browser to open it in.
pub struct Setup {
    pub script: Vec<u8>,
    pub wasm: Vec<u8>,
    chrome: PathBuf,
}

impl Setup {
    /// `None` if the tests are skipped.
    ///
    /// # Panics
    ///
    /// If the folder is set, and a file of the page or the browser is missing.
    pub fn from_env() -> Option<Self> {
        let Some(dir) = std::env::var_os(PAGE_DIR_ENV).filter(|dir| !dir.is_empty()) else {
            eprintln!("skipped: set {PAGE_DIR_ENV} to run this test in a browser");
            return None;
        };
        let dir = PathBuf::from(dir);
        let read = |name: &str| {
            let path = dir.join(name);
            std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        };
        let chrome = std::env::var_os(CHROME_ENV)
            .unwrap_or_else(|| panic!("{PAGE_DIR_ENV} is set, but {CHROME_ENV} is not"));
        Some(Self {
            script: read("approval_page.js"),
            wasm: read("approval_page_bg.wasm"),
            chrome: chrome.into(),
        })
    }

    /// Open `url` in a new browser.
    pub fn open(&self, url: &str) -> Browser {
        let profile = tempfile::tempdir().unwrap();
        let chrome = Command::new(&self.chrome)
            .args([
                "--headless",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-gpu",
                "--disable-sync",
                "--no-default-browser-check",
                "--no-first-run",
                "--no-proxy-server",
                "--password-store=basic",
                "--use-mock-keychain",
                // Keeps the browser running once the page has loaded.
                "--remote-debugging-port=0",
                // Nothing but loopback can be reached.
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
            ])
            .arg(format!("--user-data-dir={}", profile.path().display()))
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("start {}: {e}", self.chrome.display()));
        Browser { chrome, profile }
    }
}

/// A running browser, ended when dropped.
pub struct Browser {
    chrome: Child,
    profile: TempDir,
}

impl Drop for Browser {
    fn drop(&mut self) {
        let _ = self.chrome.kill();
        let _ = self.chrome.wait();
        // Its helper processes end after it, and may still write to the profile.
        for _ in 0..50 {
            if std::fs::remove_dir_all(self.profile.path()).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
