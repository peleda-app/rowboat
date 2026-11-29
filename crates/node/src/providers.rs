use std::sync::Arc;

use rowboat_api::{AccountSetup, NodeError, Secret};
use rowboat_discover::Security;
use serde_json::json;
use skein_accounts::{
    AccountRecord, Auth, PimFactory, PimKind, PimSettings, ProviderFactory, ProviderKind,
    SendSettings, SenderFactory, SenderKind,
};
use skein_core::{AccountId, Credentials, TenantId, TlsRoots};
use skein_mail::{MailError, MailProvider};
use skein_pim::{PimError, PimProvider};
use skein_send::{SendError, Sender};

use crate::errors;

/// The provider and sender factories a profile runs with. Desktop: IMAP and SMTP, CalDAV and
/// CardDAV, JMAP for calendars and contacts; tests: Skein's fakes (`testing::FakeProviders`). Any
/// mail account kind other than IMAP with SMTP is refused, and calendars and contacts that need
/// OAuth (Google, Graph) too.
#[derive(Clone)]
pub struct Providers {
    /// Builds mail providers.
    pub mail: Arc<dyn ProviderFactory>,
    /// Builds senders.
    pub send: Arc<dyn SenderFactory>,
    /// Builds calendars and contacts providers.
    pub pim: Arc<dyn PimFactory>,
}

/// IMAP and SMTP from Skein's provider crates, TLS or STARTTLS verified against the web roots.
#[derive(Debug, Clone, Default)]
pub struct ImapSmtp {
    roots: TlsRoots,
}

impl ImapSmtp {
    pub(crate) fn with_roots(roots: TlsRoots) -> Self {
        Self { roots }
    }
}

impl ProviderFactory for ImapSmtp {
    fn build(
        &self,
        record: &AccountRecord,
        credentials: Credentials,
    ) -> Result<Arc<dyn MailProvider>, MailError> {
        match record.provider {
            ProviderKind::Imap => {
                let mut settings = skein_mail_imap::ImapSettings::from_json(&record.settings)?;
                settings.roots = self.roots.clone();
                Ok(Arc::new(skein_mail_imap::ImapProvider::new(
                    settings,
                    credentials,
                )?))
            }
            _ => Err(MailError::Config("only IMAP accounts are supported".into())),
        }
    }
}

impl SenderFactory for ImapSmtp {
    fn build(
        &self,
        _: &AccountRecord,
        kind: SenderKind,
        settings: &serde_json::Value,
        credentials: Credentials,
    ) -> Result<Arc<dyn Sender>, SendError> {
        match kind {
            SenderKind::Smtp => {
                let mut settings = skein_send_smtp::SmtpSettings::from_json(settings)?;
                settings.roots = self.roots.clone();
                Ok(Arc::new(skein_send_smtp::SmtpSender::new(
                    settings,
                    Some(credentials),
                )?))
            }
            _ => Err(SendError::Invalid("only SMTP sending is supported".into())),
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DavSettings {
    #[serde(default)]
    calendars: Option<String>,
    #[serde(default)]
    contacts: Option<String>,
    #[serde(default)]
    username: Option<String>,
}

impl PimFactory for ImapSmtp {
    fn build(
        &self,
        record: &AccountRecord,
        settings: &PimSettings,
        credentials: Credentials,
    ) -> Result<Arc<dyn PimProvider>, PimError> {
        let account_user = || {
            record
                .settings
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned()
        };
        match settings.kind {
            PimKind::Dav => {
                let dav: DavSettings = serde_json::from_value(settings.settings.clone())
                    .map_err(|_| PimError::Config("calendar settings".into()))?;
                let username = dav.username.unwrap_or_else(account_user);
                let mut config = skein_pim_dav::DavConfig::at("", &username, credentials);
                config.calendars = dav.calendars;
                config.contacts = dav.contacts;
                config.roots = self.roots.clone();
                Ok(Arc::new(skein_pim_dav::DavProvider::new(config)?))
            }
            PimKind::Jmap => {
                let mut jmap = skein_pim_jmap::JmapPimSettings::from_json(&settings.settings)?;
                if jmap.username.is_empty() {
                    jmap.username = account_user();
                }
                jmap.roots = self.roots.clone();
                Ok(Arc::new(skein_pim_jmap::JmapPimProvider::new(
                    jmap,
                    credentials,
                )?))
            }
            PimKind::Google | PimKind::Graph => Err(PimError::Config(
                "calendars that need OAuth are not supported".into(),
            )),
        }
    }
}

impl Providers {
    /// IMAP and SMTP, CalDAV and CardDAV, JMAP calendars and contacts.
    pub fn imap_smtp() -> Self {
        Self::over(ImapSmtp::default())
    }

    pub(crate) fn over(factory: ImapSmtp) -> Self {
        let factory = Arc::new(factory);
        Self {
            mail: factory.clone(),
            send: factory.clone(),
            pim: factory,
        }
    }
}

/// Skein's calendars and contacts settings for a setup: the provider crate's own settings, no
/// secret.
pub(crate) fn pim_settings(setup: &rowboat_api::PimSetup, own_password: bool) -> PimSettings {
    let (kind, settings) = match setup.kind {
        rowboat_api::PimKind::Dav => (
            PimKind::Dav,
            json!({
                "calendars": setup.calendars,
                "contacts": setup.contacts,
                "username": setup.username,
            }),
        ),
        rowboat_api::PimKind::Jmap => (
            PimKind::Jmap,
            json!({
                "url": setup.calendars.clone().or_else(|| setup.contacts.clone()).unwrap_or_default(),
                "username": setup.username.clone().unwrap_or_default(),
            }),
        ),
        rowboat_api::PimKind::Google => (PimKind::Google, json!({})),
        rowboat_api::PimKind::Graph => (PimKind::Graph, json!({})),
    };
    PimSettings {
        kind,
        settings,
        auth: own_password.then_some(skein_accounts::PimAuth::Password),
    }
}

/// Signs in to the account's calendars and contacts with `password` and lists the collections.
/// Nothing is stored.
pub(crate) async fn pim_sign_in(
    providers: &Providers,
    tenant: &TenantId,
    record: &AccountRecord,
    settings: &PimSettings,
    password: String,
) -> Result<usize, NodeError> {
    let provider = providers
        .pim
        .build_in(
            tenant,
            record,
            settings,
            Credentials::Password { secret: password },
        )
        .map_err(|e| errors::pim(&e))?;
    let mut session = provider.connect().await.map_err(|e| errors::pim(&e))?;
    let found = session.collections().await.map_err(|e| errors::pim(&e));
    let _ = session.logout().await;
    Ok(found?.len())
}

fn security(s: Security) -> &'static str {
    match s {
        Security::Tls => "tls",
        Security::StartTls => "starttls",
    }
}

/// Skein's account record for a setup: IMAP with a password, SMTP submission with the same user
/// name, TLS or STARTTLS only. Holds no secret.
pub(crate) fn record_for(account: &AccountId, setup: &AccountSetup) -> AccountRecord {
    AccountRecord {
        account: account.clone(),
        provider: ProviderKind::Imap,
        settings: json!({
            "host": setup.imap.host,
            "port": setup.imap.port,
            "security": security(setup.imap.security),
            "username": setup.username,
        }),
        auth: Auth::Password,
        include: None,
        exclude: Vec::new(),
        paused: false,
        send: Some(SendSettings {
            kind: SenderKind::Smtp,
            settings: json!({
                "host": setup.smtp.host,
                "port": setup.smtp.port,
                "security": security(setup.smtp.security),
                "username": setup.username,
            }),
        }),
        pim: None,
    }
}

/// Signs in to the account's IMAP server (opening a session lists capabilities and signs in;
/// listing mailboxes proves the session works) and checks its SMTP server, with `secret`.
/// Nothing is stored.
pub(crate) async fn sign_in(
    providers: &Providers,
    tenant: &TenantId,
    record: &AccountRecord,
    secret: &Secret,
) -> Result<(), NodeError> {
    let password = secret
        .expose_str()
        .ok_or(NodeError::InvalidInput)?
        .to_owned();
    let provider = providers
        .mail
        .build_in(
            tenant,
            record,
            Credentials::Password {
                secret: password.clone(),
            },
        )
        .map_err(|e| errors::mail(&e))?;
    let mut session = provider.connect().await.map_err(|e| errors::mail(&e))?;
    session.mailboxes().await.map_err(|e| errors::mail(&e))?;
    let (kind, settings) = record.sender().ok_or(NodeError::NoSender)?;
    let sender = providers
        .send
        .build_in(
            tenant,
            record,
            kind,
            &settings,
            Credentials::Password { secret: password },
        )
        .map_err(|e| errors::send(&e))?;
    sender.check().await.map_err(|e| errors::send(&e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use skein_core::tls::testing::TestCa;
    use skein_mail::MailCause;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    use super::*;

    async fn refusing_imap(ca: &TestCa) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = ca.acceptor();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut io = BufReader::new(tls);
                    let _ = io
                        .get_mut()
                        .write_all(b"* OK [CAPABILITY IMAP4rev1] ready\r\n")
                        .await;
                    let mut line = String::new();
                    while matches!(io.read_line(&mut line).await, Ok(n) if n > 0) {
                        let tag = line.split(' ').next().unwrap_or("x").to_owned();
                        let answer = if line.to_ascii_uppercase().contains("CAPABILITY") {
                            format!("* CAPABILITY IMAP4rev1\r\n{tag} OK done\r\n")
                        } else {
                            format!("{tag} NO [AUTHENTICATIONFAILED] no\r\n")
                        };
                        let _ = io.get_mut().write_all(answer.as_bytes()).await;
                        line.clear();
                    }
                });
            }
        });
        port
    }

    fn record(port: u16, security: &str) -> AccountRecord {
        let mut record = record_for(
            &AccountId::new("a1").unwrap(),
            &AccountSetup {
                address: rowboat_api::EmailAddress::new("ada@example.com").unwrap(),
                display_name: None,
                username: "ada".into(),
                imap: rowboat_api::Endpoint::new("127.0.0.1", port, Security::Tls).unwrap(),
                smtp: rowboat_api::Endpoint::new("127.0.0.1", port, Security::Tls).unwrap(),
            },
        );
        record.settings["security"] = json!(security);
        record
    }

    async fn connect(factory: &ImapSmtp, record: &AccountRecord) -> MailCause {
        let provider = ProviderFactory::build(
            factory,
            record,
            Credentials::Password {
                secret: "pw".into(),
            },
        );
        match provider {
            Err(e) => e.cause(),
            Ok(p) => p.connect().await.err().expect("refused").cause(),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn extra_roots_are_trusted_and_verification_stays_on() {
        let ca = TestCa::new(&["127.0.0.1"]);
        let port = refusing_imap(&ca).await;
        let tls = record(port, "tls");
        assert_eq!(
            connect(&ImapSmtp::with_roots(ca.roots()), &tls).await,
            MailCause::Auth
        );
        assert_eq!(connect(&ImapSmtp::default(), &tls).await, MailCause::Tls);
        let other = TestCa::new(&["127.0.0.1"]);
        assert_eq!(
            connect(&ImapSmtp::with_roots(other.roots()), &tls).await,
            MailCause::Tls
        );
    }

    #[test]
    fn extra_roots_never_allow_plain_text_to_a_remote_host() {
        let ca = TestCa::new(&["127.0.0.1"]);
        let mut plain = record(143, "plain");
        plain.settings["host"] = json!("imap.example.com");
        let built = ProviderFactory::build(
            &ImapSmtp::with_roots(ca.roots()),
            &plain,
            Credentials::Password {
                secret: "pw".into(),
            },
        );
        assert_eq!(built.err().map(|e| e.cause()), Some(MailCause::Insecure));
    }
}
