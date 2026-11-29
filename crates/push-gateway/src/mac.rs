use serde::Serialize;
use subtle::ConstantTimeEq;

use crate::Target;

/// Bytes of a binding key.
pub const KEY_LEN: usize = 32;
/// Bytes of a challenge code and of a receipt MAC.
pub const CODE_LEN: usize = 32;

/// The gateway's binding keys: challenges and receipts are issued under `current` and accepted
/// under `current` or `previous`, so the key rotates without dropping every registration at
/// once. `Debug` hides both.
#[derive(Clone)]
pub struct BindingKeys {
    current: [u8; KEY_LEN],
    previous: Option<[u8; KEY_LEN]>,
}

impl std::fmt::Debug for BindingKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BindingKeys")
            .field("previous", &self.previous.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct MacInput<'a> {
    label: &'static str,
    device: &'a [u8; 32],
    target: &'a Target,
    issued_ms: i64,
}

impl BindingKeys {
    /// Keys with `current` and an optional `previous`.
    pub fn new(current: [u8; KEY_LEN], previous: Option<[u8; KEY_LEN]>) -> Self {
        Self { current, previous }
    }

    fn mac_with(
        key: &[u8; KEY_LEN],
        label: &'static str,
        device: &[u8; 32],
        target: &Target,
        issued_ms: i64,
    ) -> [u8; CODE_LEN] {
        let input = crate::encode(&MacInput {
            label,
            device,
            target,
            issued_ms,
        });
        *blake3::keyed_hash(key, &input).as_bytes()
    }

    pub(crate) fn issue(
        &self,
        label: &'static str,
        device: &[u8; 32],
        target: &Target,
        issued_ms: i64,
    ) -> [u8; CODE_LEN] {
        Self::mac_with(&self.current, label, device, target, issued_ms)
    }

    pub(crate) fn accepts(
        &self,
        label: &'static str,
        device: &[u8; 32],
        target: &Target,
        issued_ms: i64,
        mac: &[u8; CODE_LEN],
    ) -> bool {
        let cur = Self::mac_with(&self.current, label, device, target, issued_ms);
        let mut ok: bool = cur.ct_eq(mac).into();
        if let Some(prev) = &self.previous {
            let p = Self::mac_with(prev, label, device, target, issued_ms);
            ok |= bool::from(p.ct_eq(mac));
        }
        ok
    }
}
