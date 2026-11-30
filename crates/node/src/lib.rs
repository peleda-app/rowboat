//! Peleda's node: the builder that composes Skein's engine, the `skein-view` mail database,
//! Baton's lease, liveness and signal implementations, the content pipeline the app hands in and
//! the spam and category hooks, behind [`rowboat_api::NodeApi`].
//!
//! ```ignore
//! let node = Node::builder()
//!     .profile(Profile::Desktop)
//!     .data_dir(app_data_dir.join("node"))
//!     .keystore(keystore)     // the app's vault adapter
//!     .content(content)       // the app's sandboxed rinse workers
//!     .build()
//!     .await?;
//! let api = node.api();
//! node.start().await;
//! // ...
//! node.shutdown().await;
//! ```
//!
//! The node never parses message bytes: `skein-view` gets its parser through the content
//! pipeline, and every render is checked with `rinse_mail::verify_rendered`. Secrets live only in
//! the keystore (the node's identity and master key) and, sealed under keys derived from the
//! master key, in the objects directory (account passwords). Logs carry ids, counts and kinds.

mod activity;
mod aliases;
mod api;
mod blind;
mod blobs;
mod boot;
mod clock;
mod discovery;
mod errors;
mod events;
mod fallback;
mod group;
mod handover;
mod leases;
mod lost;
mod notify;
mod original;
mod overlay;
mod parser;
mod pim;
mod probe;
mod proposals;
mod providers;
mod push;
mod random;
pub mod records;
mod relay;
mod run;
mod sync;
mod tasks;
#[cfg(feature = "testing")]
pub mod testing;
mod withdraw;

pub use blind::flows::fuzz_mirror;
pub use blind::{BLIND_CERT_MS, BlindSync, BlindTiming};
pub use blobs::{BlobCache, BlobCacheReport};
pub use boot::{BuildError, KEY_NAMES, Node, NodeBuilder, Profile, Push, TestTiming};
pub use clock::{Clock, ManualClock, MonotonicClock, SystemClock};
pub use fallback::{FallbackTiming, fuzz_leaving};
pub use group::ServerInvite;
pub use lost::{DEFAULT_SELF_LOCK_MS, WipeHook};
pub use probe::ServerProber;
pub use providers::{ImapSmtp, Providers};
pub use push::{PUSH_KEY_NAME, PushSenders};
pub use relay::{PortalTickets, RelayTickets};
pub use withdraw::fuzz_withdraw;
