//! The checks every caller runs on what a service returns, the checks every implementation runs
//! on requests before they leave, and the rules that recognize the alias a message came through.
//! Pure: no I/O, deterministic.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    Alias, AliasAddress, AliasError, AliasId, AliasMode, AliasPage, CreateAlias, MAX_CREDENTIAL,
    MAX_DOMAINS, MAX_MAILBOXES, MAX_NAME_CHARS, MAX_NOTE_CHARS, MAX_PAGE, ReplyMode, Secret,
    ServiceInfo, ServiceKind, domain_ok, under,
};

/// Most recipients [`recognize`] looks at.
pub const MAX_RECIPIENTS: usize = 100;

fn invisible(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

fn one_line(text: &str, max: usize) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= max
        && !text.chars().any(|c| c.is_control() || invisible(c))
}

/// A note: one line of 1 to [`MAX_NOTE_CHARS`] characters without control, bidi or invisible
/// characters.
pub fn note(text: &str) -> Result<(), AliasError> {
    if one_line(text, MAX_NOTE_CHARS) {
        Ok(())
    } else {
        Err(AliasError::InvalidInput)
    }
}

/// A note as a service keeps it, made into one that passes [`note`]: runs of whitespace and
/// control characters become one space, bidi and invisible characters go, the text is cut to
/// [`MAX_NOTE_CHARS`] characters; `None` when nothing is left. Implementations use it for notes
/// the person wrote on the service's website, which may span lines.
pub fn clean_note(raw: &str) -> Option<String> {
    let mut out: Vec<char> = Vec::new();
    let mut gap = false;
    for c in raw.chars() {
        if c.is_whitespace() || c.is_control() {
            gap = true;
            continue;
        }
        if invisible(c) {
            continue;
        }
        if out.len() >= MAX_NOTE_CHARS {
            break;
        }
        if gap && !out.is_empty() {
            if out.len() + 1 >= MAX_NOTE_CHARS {
                break;
            }
            out.push(' ');
        }
        gap = false;
        out.push(c);
    }
    let text: String = out.into_iter().collect();
    (!text.is_empty()).then_some(text)
}

/// A credential: 1 to [`MAX_CREDENTIAL`] bytes of printable ASCII.
pub fn credential(secret: &Secret) -> Result<(), AliasError> {
    let b = secret.expose();
    if !b.is_empty() && b.len() <= MAX_CREDENTIAL && b.iter().all(|c| c.is_ascii_graphic()) {
        Ok(())
    } else {
        Err(AliasError::InvalidInput)
    }
}

fn domains(list: &[String]) -> bool {
    list.len() <= MAX_DOMAINS
        && list.iter().all(|d| domain_ok(d))
        && list.iter().collect::<BTreeSet<_>>().len() == list.len()
}

/// A connector's description: a display name, plausible distinct domains in every list, reply
/// domains exactly when replies exist, a header name of `[a-z0-9-]` (1 to 64), and nothing
/// claimed beyond what the capabilities allow. [`AliasError::Malformed`] otherwise.
pub fn info(info: &ServiceInfo) -> Result<(), AliasError> {
    let header_ok = info.recipient_header.as_deref().is_none_or(|h| {
        !h.is_empty()
            && h.len() <= 64
            && h.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    let replies = info.capabilities.reply != ReplyMode::None;
    let ok = one_line(&info.name, MAX_NAME_CHARS)
        && domains(&info.forwarding_domains)
        && domains(&info.reply_domains)
        && domains(&info.custom_domains)
        && replies == !info.reply_domains.is_empty()
        && (info.recipient_header.is_none() || !info.forwarding_domains.is_empty())
        && header_ok;
    if ok {
        Ok(())
    } else {
        Err(AliasError::Malformed)
    }
}

/// A request for a new alias: its mode supported, a custom address that forms a valid address
/// on an allowed domain, a note only where notes exist and valid. [`AliasError::Unsupported`]
/// for a mode or a note the service lacks, [`AliasError::InvalidInput`] for the rest.
pub fn create(info: &ServiceInfo, request: &CreateAlias) -> Result<(), AliasError> {
    let caps = info.capabilities;
    match &request.mode {
        AliasMode::Random if !caps.create_random => return Err(AliasError::Unsupported),
        AliasMode::Random => {}
        AliasMode::Custom { .. } if !caps.create_custom => return Err(AliasError::Unsupported),
        AliasMode::Custom { local_part, domain } => {
            let address = AliasAddress::from_parts(local_part, domain)?;
            if address.as_str() != format!("{local_part}@{domain}") {
                return Err(AliasError::InvalidInput);
            }
            if !info.custom_domains.is_empty() && !info.custom_domains.iter().any(|d| d == domain) {
                return Err(AliasError::InvalidInput);
            }
        }
    }
    match &request.note {
        Some(_) if !caps.notes => Err(AliasError::Unsupported),
        Some(n) => note(n),
        None => Ok(()),
    }
}

/// One alias from the service: an ordinary address and mailboxes
/// ([`AliasAddress::is_ordinary`]), a valid note, at most [`MAX_MAILBOXES`] distinct mailboxes,
/// a creation time not before 1970. [`AliasError::Malformed`] otherwise.
pub fn alias(alias: &Alias) -> Result<(), AliasError> {
    let ok = alias.address.is_ordinary()
        && alias.mailboxes.iter().all(AliasAddress::is_ordinary)
        && alias.note.as_deref().is_none_or(|n| note(n).is_ok())
        && alias.mailboxes.len() <= MAX_MAILBOXES
        && alias.mailboxes.iter().collect::<BTreeSet<_>>().len() == alias.mailboxes.len()
        && alias.created_at.is_none_or(|t| t >= 0);
    if ok {
        Ok(())
    } else {
        Err(AliasError::Malformed)
    }
}

/// One page from the service: at most [`MAX_PAGE`] aliases, each passing [`alias`], every id and
/// address once, and a `next` that differs from the token the page was asked with.
/// [`AliasError::Malformed`] otherwise.
pub fn page(page: &AliasPage, asked: Option<&crate::PageToken>) -> Result<(), AliasError> {
    if page.aliases.len() > MAX_PAGE {
        return Err(AliasError::Malformed);
    }
    let mut ids = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for a in &page.aliases {
        alias(a)?;
        if !ids.insert(&a.id) || !addresses.insert(&a.address) {
            return Err(AliasError::Malformed);
        }
    }
    if page.next.is_some() && page.next.as_ref() == asked {
        return Err(AliasError::Malformed);
    }
    Ok(())
}

/// The alias a create returned: passes [`alias`], is enabled, and for a custom request has
/// exactly the address asked for. [`AliasError::Malformed`] otherwise.
pub fn created(request: &CreateAlias, got: &Alias) -> Result<(), AliasError> {
    alias(got)?;
    let address_ok = match &request.mode {
        AliasMode::Random => true,
        AliasMode::Custom { local_part, domain } => {
            got.address.as_str() == format!("{local_part}@{domain}")
        }
    };
    if got.enabled && address_ok {
        Ok(())
    } else {
        Err(AliasError::Malformed)
    }
}

/// The alias an enable or disable returned: passes [`alias`], has the id asked for and the
/// state asked for. [`AliasError::Malformed`] otherwise.
pub fn toggled(id: &AliasId, enabled: bool, got: &Alias) -> Result<(), AliasError> {
    alias(got)?;
    if &got.id == id && got.enabled == enabled {
        Ok(())
    } else {
        Err(AliasError::Malformed)
    }
}

/// Whether `address` lies under one of [`ServiceInfo::reply_domains`]. Always false for a
/// service without replies. Necessary, never sufficient: services keep ordinary aliases on the
/// same domains, so callers use [`is_reverse`].
pub fn is_reverse_address(info: &ServiceInfo, address: &AliasAddress) -> bool {
    info.capabilities.reply != ReplyMode::None
        && info
            .reply_domains
            .iter()
            .any(|d| under(address.domain(), d))
}

/// Whether `address` has the form of one of the connector's reverse addresses: under its reply
/// domains ([`is_reverse_address`]) and in its reverse format
/// ([`crate::AliasConnector::is_reverse`]). The form alone never proves the service handed the
/// address out for this person; the node also requires that it can account for it.
pub fn is_reverse(connector: &dyn crate::AliasConnector, address: &AliasAddress) -> bool {
    is_reverse_address(connector.info(), address) && connector.is_reverse(address)
}

/// A reverse address from the service: under one of its reply domains, and never the recipient
/// it stands for, so a reply can never leave straight for the correspondent with the person's
/// own address. [`AliasError::Malformed`] otherwise. Callers holding the connector also require
/// [`is_reverse`].
pub fn reverse(
    info: &ServiceInfo,
    recipient: &AliasAddress,
    got: &AliasAddress,
) -> Result<(), AliasError> {
    if is_reverse_address(info, got) && got != recipient {
        Ok(())
    } else {
        Err(AliasError::Malformed)
    }
}

/// What the account's own receiving server reported about a message: the domains of DKIM
/// passes in the topmost `Authentication-Results` field, only when that field's authserv-id is
/// one of the account's receivers. Anything else in the header can be written by the sender and
/// never goes here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReceiverAuth {
    /// Lowercase `header.d` domains of `dkim=pass` results.
    pub dkim_pass: Vec<String>,
}

/// Whether the service forwarded the message: the receiver reported a DKIM pass for one of its
/// [`ServiceInfo::forwarding_domains`] (or a name under one).
pub fn forwarded_by(info: &ServiceInfo, auth: &ReceiverAuth) -> bool {
    auth.dkim_pass.iter().any(|d| {
        info.forwarding_domains
            .iter()
            .any(|f| under(&d.to_ascii_lowercase(), f))
    })
}

/// A header field together with the DKIM signing domain whose signature covers it, as the
/// caller's content pipeline reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeader {
    /// The field name, any case.
    pub name: String,
    /// The field value.
    pub value: String,
    /// The `d=` of a signature listing this field in `h=`.
    pub signed_by: String,
}

/// The alias address the service wrote into its [`ServiceInfo::recipient_header`], trusted only
/// when a signature of one of the service's forwarding domains covers that field and the
/// receiver reported a pass for exactly that signing domain. A header the service does not sign,
/// or one signed by anybody else, is ignored. The value is one address, angle brackets allowed.
pub fn header_recipient(
    info: &ServiceInfo,
    auth: &ReceiverAuth,
    headers: &[SignedHeader],
) -> Option<AliasAddress> {
    let name = info.recipient_header.as_deref()?;
    headers.iter().find_map(|h| {
        let signer = h.signed_by.to_ascii_lowercase();
        let trusted = h.name.eq_ignore_ascii_case(name)
            && info.forwarding_domains.iter().any(|f| under(&signer, f))
            && auth
                .dkim_pass
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&signer));
        if !trusted {
            return None;
        }
        let v = h.value.trim();
        let v = v
            .strip_prefix('<')
            .and_then(|v| v.strip_suffix('>'))
            .unwrap_or(v);
        AliasAddress::new(v).ok()
    })
}

/// The aliases one connected service holds, as the caller keeps them.
#[derive(Debug, Clone, Copy)]
pub struct Known<'a> {
    /// The service.
    pub service: &'a ServiceKind,
    /// Its aliases.
    pub aliases: &'a [Alias],
}

/// What a message offers for recognition.
#[derive(Debug, Clone, Copy, Default)]
pub struct Evidence<'a> {
    /// `To` then `Cc` addresses, as written (any case); only the first [`MAX_RECIPIENTS`] count.
    pub recipients: &'a [String],
    /// The services that forwarded it ([`forwarded_by`]).
    pub forwarded: &'a [ServiceKind],
    /// Alias addresses from [`header_recipient`], with the service whose header named them.
    pub vouched: &'a [(ServiceKind, AliasAddress)],
}

/// The alias a message came through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recognized {
    /// The service.
    pub service: ServiceKind,
    /// The alias's id there.
    pub alias: AliasId,
    /// Its address.
    pub address: AliasAddress,
    /// Whether the service named this alias in its own signed recipient header
    /// ([`header_recipient`]). A recipient address is written by the sender and never verifies,
    /// even in a forward the service signed.
    pub verified: bool,
}

/// The alias a message came through, or `None`. Only aliases the caller already knows count: a
/// header or a recipient never creates one. In order: an address the service vouched for in its
/// signed header (verified); a recipient that is an alias of a service that forwarded the
/// message (unverified); a recipient that is any known alias (unverified). A forward signed by
/// the service proves nothing about `To`: anybody with an account at the service can have it
/// sign a message addressed in `To` to another person's alias and replay it. Ties go to the
/// first recipient, then the smallest service kind. Disabled aliases count (mail may predate the
/// switch).
pub fn recognize(evidence: &Evidence<'_>, known: &[Known<'_>]) -> Option<Recognized> {
    let mut sorted: Vec<&Known<'_>> = known.iter().collect();
    sorted.sort_by(|a, b| a.service.cmp(b.service));
    let mut index: BTreeMap<&str, (&ServiceKind, &Alias)> = BTreeMap::new();
    for k in &sorted {
        for a in k.aliases {
            index.entry(a.address.as_str()).or_insert((k.service, a));
        }
    }
    let hit = |service: &ServiceKind, a: &Alias, verified: bool| Recognized {
        service: service.clone(),
        alias: a.id.clone(),
        address: a.address.clone(),
        verified,
    };
    for (service, address) in evidence.vouched {
        if !evidence.forwarded.contains(service) {
            continue;
        }
        if let Some((s, a)) = index.get(address.as_str())
            && *s == service
        {
            return Some(hit(s, a, true));
        }
    }
    let recipients: Vec<String> = evidence
        .recipients
        .iter()
        .take(MAX_RECIPIENTS)
        .map(|r| r.to_ascii_lowercase())
        .collect();
    let found: Vec<(&ServiceKind, &Alias)> = recipients
        .iter()
        .filter_map(|r| index.get(r.trim()).copied())
        .collect();
    if let Some((s, a)) = found.iter().find(|(s, _)| evidence.forwarded.contains(s)) {
        return Some(hit(s, a, false));
    }
    found.first().map(|(s, a)| hit(s, a, false))
}

#[cfg(test)]
mod tests;
