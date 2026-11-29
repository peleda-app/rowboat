//! The Original view and the untrusted parts of a message as the app receives them (NODE.md,
//! "Original view and Rinse"): the message's own HTML made safe by the content pipeline in its
//! strictest mode, remote images only for senders the person allowed, the raw source, and
//! attachments decoded by the pipeline.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

pub use rowboat_remote::{MAX_SENDERS as MAX_REMOTE_SENDERS, RemoteSenders};

use crate::NodeError;
use crate::ids::EmailAddress;

/// The Content-Security-Policy the app renders [`OriginalView::html`] under, in a frame with an
/// opaque origin (`sandbox` without `allow-scripts` and `allow-same-origin`): nothing loads
/// from the network and nothing runs. Images are the view's own, handed in as `data:` or `blob:`
/// URLs for their `peleda-image:` references.
pub const ORIGINAL_VIEW_CSP: &str = "default-src 'none'; img-src data: blob:; style-src 'unsafe-inline'; font-src 'none'; media-src 'none'; connect-src 'none'; object-src 'none'; frame-src 'none'; child-src 'none'; worker-src 'none'; manifest-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'";
/// Most bytes of [`MessageSource::bytes`].
pub const MAX_SOURCE_BYTES: usize = 4 << 20;
/// Most remote images one view loads.
pub const MAX_VIEW_REMOTE_IMAGES: usize = 32;

/// A message as its sender laid it out, made safe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginalView {
    /// The sanitized body markup without `html`, `head` and `body`: no script, style sheet,
    /// frame, form, event handler or remote URL. Images point at `peleda-image:<id>` (an id of
    /// [`OriginalView::images`]) or `peleda-remote:<index>` (a remote image not loaded: show a
    /// placeholder), links at `peleda-link:<index>` (an index of [`OriginalView::links`]); an
    /// unknown reference is missing. `None` when the message has no HTML or it could not be
    /// made safe: the app shows its normal view.
    pub html: Option<String>,
    /// Images re-encoded by the content pipeline (inline parts and loaded remote images).
    pub images: Vec<OriginalImage>,
    /// Link destinations `peleda-link:<index>` stands for; the app opens them with its usual
    /// link warnings, never inside the view.
    pub links: Vec<String>,
    /// The single `From` address consent is asked for, when there is exactly one.
    pub sender: Option<EmailAddress>,
    /// What happened to the remote images.
    pub remote: RemoteState,
    /// What the pipeline removed.
    pub findings: OriginalFindings,
}

/// One image of the view: a PNG without metadata made by the content pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginalImage {
    /// Lowercase hex BLAKE3 of `png`.
    pub id: String,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// The PNG.
    pub png: Bytes,
}

/// What became of the remote images of a view. Tracking pixels are never counted or loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum RemoteState {
    /// The message uses none.
    None,
    /// The sender is not allowed: nothing was requested.
    Blocked {
        /// Remote images in the message.
        count: u32,
    },
    /// The sender is allowed but the message is junk or suspicious (its sender may be forged):
    /// nothing was requested.
    Withheld {
        /// Remote images in the message.
        count: u32,
    },
    /// The sender is allowed but this node has no fetcher: nothing was requested.
    Unavailable {
        /// Remote images in the message.
        count: u32,
    },
    /// The sender is allowed and the images were requested.
    Loaded {
        /// Images loaded and re-encoded.
        loaded: u32,
        /// Images that failed to load or to decode, or past [`MAX_VIEW_REMOTE_IMAGES`].
        failed: u32,
    },
}

/// Counts of what the content pipeline removed from the view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OriginalFindings {
    /// Scripts, event handlers and script URLs.
    pub scripts_removed: u32,
    /// Frames, objects, embeds, forms, meta refresh and base elements.
    pub active_content_removed: u32,
    /// Remote references of every kind (images, backgrounds, style sheets, fonts).
    pub remote_references: u32,
    /// Tracking pixels dropped.
    pub tracking_pixels: u32,
    /// Images that could not be decoded or broke a limit.
    pub images_dropped: u32,
    /// Hidden elements whose content was dropped.
    pub hidden_content: u32,
    /// The body was cut to fit a limit.
    pub truncated: bool,
    /// The MIME structure was damaged.
    pub damaged_structure: bool,
}

/// The raw source of a message, for showing as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageSource {
    /// The first bytes of the original, at most [`MAX_SOURCE_BYTES`]; untrusted, shown only as
    /// plain text.
    pub bytes: Bytes,
    /// The size of the whole original.
    pub size: u64,
    /// Whether `bytes` is only the start.
    pub truncated: bool,
}

/// An attachment transfer-decoded by the content pipeline. The bytes are the sender's, untrusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentFile {
    /// The part id.
    pub part: u32,
    /// The file name, normalized for display.
    pub file_name: Option<String>,
    /// The declared media type, lowercase.
    pub media_type: String,
    /// The decoded bytes.
    pub bytes: Bytes,
}

/// Checks a consent entry as typed: an address or a domain after trimming and lowercasing.
pub fn remote_sender(entry: &str) -> Result<(), NodeError> {
    RemoteSenders::default()
        .with(entry, true)
        .map(|_| ())
        .map_err(|_| NodeError::InvalidInput)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consent_entries_are_addresses_or_domains() {
        assert_eq!(remote_sender(" News@Example.org"), Ok(()));
        assert_eq!(remote_sender("example.org"), Ok(()));
        for bad in ["", "two words@example.org", "@example.org", "a@b@c", ".x"] {
            assert_eq!(remote_sender(bad), Err(NodeError::InvalidInput), "{bad:?}");
        }
    }

    #[test]
    fn the_policy_forbids_scripts_network_and_same_origin_tricks() {
        for d in [
            "default-src 'none'",
            "connect-src 'none'",
            "base-uri 'none'",
            "form-action 'none'",
            "object-src 'none'",
        ] {
            assert!(ORIGINAL_VIEW_CSP.contains(d), "{d}");
        }
        assert!(!ORIGINAL_VIEW_CSP.contains("script-src"));
        assert!(!ORIGINAL_VIEW_CSP.contains("http"));
        assert!(!ORIGINAL_VIEW_CSP.contains("'unsafe-eval'"));
    }

    #[test]
    fn remote_states_have_a_tagged_wire_form() {
        let s = serde_json::to_string(&RemoteState::Loaded {
            loaded: 2,
            failed: 1,
        })
        .unwrap();
        assert_eq!(s, r#"{"state":"loaded","loaded":2,"failed":1}"#);
        assert_eq!(
            serde_json::to_string(&RemoteState::None).unwrap(),
            r#"{"state":"none"}"#
        );
    }
}
