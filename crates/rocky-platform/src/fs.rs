#[cfg_attr(not(target_family = "wasm"), path = "fs/native.rs")]
#[cfg_attr(target_family = "wasm", path = "fs/browser.rs")]
mod platform;

pub use platform::*;

#[cfg(not(unix))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileIdentity {}

#[cfg(not(unix))]
pub fn identity(_: impl AsRef<std::path::Path>) -> std::io::Result<FileIdentity> {
    Err(std::io::ErrorKind::Unsupported.into())
}
