//! Which content pipeline the server's nodes run: rinse's sandboxed worker processes
//! (`rinse-mail-process` with this platform's launcher, running `rinse-worker-host`), the same
//! walls the desktop app puts around every message. In-process parsing (`rinse-mail-direct`,
//! no wall) only when the configuration asks for it by name, for development.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rinse_mail::Content;

use crate::config::ContentConfig;

/// The worker executable's file name, looked for next to `rowboat` when `[content] worker` is
/// not set.
pub const WORKER: &str = "rinse-worker-host";

/// What [`choose`] decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// Sandboxed worker processes running this executable.
    Sandboxed(PathBuf),
    /// In-process parsing, asked for by `in_process = true`.
    InProcess,
    /// The worker executable is not there.
    Missing(PathBuf),
    /// This platform has no process sandbox.
    NoSandbox,
}

/// Picks the pipeline from the configuration, the directory of the running executable and
/// whether this platform has a launcher. Never falls back to in-process parsing by itself.
pub fn choose(config: &ContentConfig, exe_dir: Option<&Path>, sandboxed_platform: bool) -> Choice {
    if config.in_process {
        return Choice::InProcess;
    }
    if !sandboxed_platform {
        return Choice::NoSandbox;
    }
    let worker = match (&config.worker, exe_dir) {
        (Some(w), _) => w.clone(),
        (None, Some(dir)) => dir.join(WORKER),
        (None, None) => PathBuf::from(WORKER),
    };
    if worker.is_file() {
        Choice::Sandboxed(worker)
    } else {
        Choice::Missing(worker)
    }
}

#[cfg(target_os = "macos")]
fn launcher() -> Option<Arc<dyn rinse_sandbox::Launcher>> {
    Some(Arc::new(rinse_sandbox_macos::MacosLauncher))
}

#[cfg(target_os = "linux")]
fn launcher() -> Option<Arc<dyn rinse_sandbox::Launcher>> {
    Some(Arc::new(rinse_sandbox_linux::LinuxLauncher::new()))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn launcher() -> Option<Arc<dyn rinse_sandbox::Launcher>> {
    None
}

/// The pipeline [`choose`] picked, and the sandboxed one again to probe before serving.
pub fn build(
    config: &ContentConfig,
) -> anyhow::Result<(Arc<dyn Content>, Option<rinse_mail_process::ProcessContent>)> {
    let exe = std::env::current_exe().ok();
    let exe_dir = exe.as_deref().and_then(Path::parent);
    let launcher = launcher();
    match (choose(config, exe_dir, launcher.is_some()), launcher) {
        (Choice::Sandboxed(program), Some(launcher)) => {
            let content = rinse_mail_process::ProcessContent::new(
                launcher,
                rinse_mail_process::ProcessConfig::new(rinse_sandbox::WorkerCommand {
                    program,
                    args: Vec::new(),
                }),
            );
            tracing::info!(
                launcher = content.launcher_name(),
                "content pipeline: sandboxed worker processes"
            );
            Ok((Arc::new(content.clone()), Some(content)))
        }
        (Choice::InProcess, _) => {
            tracing::warn!(
                "content pipeline: in-process parsing without a sandbox ([content] in_process = true); not for production"
            );
            Ok((Arc::new(rinse_mail_direct::DirectContent::new()), None))
        }
        (Choice::Missing(_), _) | (Choice::Sandboxed(_), None) => Err(anyhow::anyhow!(
            "the content worker {WORKER} is missing: install it next to rowboat or set [content] worker"
        )),
        (Choice::NoSandbox, _) => Err(anyhow::anyhow!(
            "this platform has no content sandbox; set [content] in_process = true only for development"
        )),
    }
}

/// A pipeline that renders nothing, for commands that never open a node (`tenants remove`):
/// every call is [`rinse_mail::ContentError::Unavailable`].
pub struct NoContent;

#[async_trait::async_trait]
impl Content for NoContent {
    async fn render(
        &self,
        _: rinse_mail::RenderRequest,
    ) -> Result<rinse_mail::Rendered, rinse_mail::ContentError> {
        Err(rinse_mail::ContentError::Unavailable)
    }

    async fn decode_part(
        &self,
        _: rinse_mail::PartRequest,
    ) -> Result<rinse_mail::DecodedPart, rinse_mail::ContentError> {
        Err(rinse_mail::ContentError::Unavailable)
    }
}

/// Checks that the sandboxed workers start and lock down here, then warms one up. A server that
/// cannot wall its workers refuses to serve rather than parse mail without the walls.
pub async fn probe(sandboxed: Option<rinse_mail_process::ProcessContent>) -> anyhow::Result<()> {
    let Some(content) = sandboxed else {
        return Ok(());
    };
    content
        .probe()
        .await
        .map_err(|e| anyhow::anyhow!("the content worker sandbox does not work here: {e}"))?;
    content.warm_up();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(worker: Option<PathBuf>, in_process: bool) -> ContentConfig {
        ContentConfig { worker, in_process }
    }

    #[test]
    fn the_sandbox_is_the_default_and_never_falls_back_by_itself() {
        let dir = tempfile::tempdir().unwrap();
        let next_to = dir.path().join(WORKER);
        assert_eq!(
            choose(&config(None, false), Some(dir.path()), true),
            Choice::Missing(next_to.clone())
        );
        std::fs::write(&next_to, b"").unwrap();
        assert_eq!(
            choose(&config(None, false), Some(dir.path()), true),
            Choice::Sandboxed(next_to.clone())
        );
        assert_eq!(
            choose(&config(None, false), Some(dir.path()), false),
            Choice::NoSandbox
        );
        let named = dir.path().join("elsewhere");
        assert_eq!(
            choose(&config(Some(named.clone()), false), Some(dir.path()), true),
            Choice::Missing(named.clone())
        );
        std::fs::write(&named, b"").unwrap();
        assert_eq!(
            choose(&config(Some(named.clone()), false), None, true),
            Choice::Sandboxed(named)
        );
        assert_eq!(
            choose(&config(None, true), Some(dir.path()), true),
            Choice::InProcess
        );
    }

    #[test]
    fn a_missing_worker_refuses_to_build() {
        let dir = tempfile::tempdir().unwrap();
        let missing = config(Some(dir.path().join("absent")), false);
        assert!(build(&missing).is_err());
        assert!(build(&config(None, true)).unwrap().1.is_none());
    }
}
