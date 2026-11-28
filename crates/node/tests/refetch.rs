//! A message the server evicted comes back to a device that never held it: the device's read
//! misses locally and at the peers, and the refetch travels to the server, which leads the
//! account, through the command protocol.

mod common;

use std::sync::Arc;
use std::time::Duration;

use baton_lease::NodeClass;
use futures::StreamExt;
use rowboat_api::*;
use rowboat_endpoint::Endpoints;
use rowboat_endpoint_memory::MemoryEndpoints;
use rowboat_keystore_memory::MemoryKeystore;
use rowboat_node::BlobCache;
use rowboat_node::testing::{
    FakeProviders, Spec, TestNode, group_timing, reopen_as_with_blobs, test_node_as,
};
use skein_core::Flags;
use skein_mail::testing::ServerControl;

use common::{add, message, seed, until, within};

fn spec(class: NodeClass, fakes: &FakeProviders, endpoints: &Arc<dyn Endpoints>) -> Spec {
    Spec {
        class,
        fakes: fakes.clone(),
        endpoints: endpoints.clone(),
        timing: group_timing(),
        on_wipe: None,
        lock: None,
    }
}

fn cache() -> BlobCache {
    BlobCache {
        max_bytes: 0,
        max_age: Duration::from_secs(365 * 86_400),
        every: Duration::from_secs(365 * 86_400),
    }
}

fn confirm_next(on: &TestNode) -> tokio::task::JoinHandle<()> {
    let api = on.node.api();
    let mut events = api.group_events();
    tokio::spawn(async move {
        while let Some(e) = events.next().await {
            if let GroupEvent::PairingCheck {
                pairing,
                confirm: true,
                ..
            } = e
            {
                let _ = api.confirm_pairing(&pairing, true).await;
                break;
            }
        }
    })
}

async fn ids(api: &dyn NodeApi, account: &AccountId) -> Vec<(MessageId, String)> {
    api.list_messages(ListQuery {
        scope: Scope::All {
            account: Some(account.clone()),
        },
        unread_only: false,
        cursor: None,
        limit: 200,
    })
    .await
    .map(|p| {
        p.items
            .into_iter()
            .map(|e| (e.id, e.subject.unwrap_or_default()))
            .collect()
    })
    .unwrap_or_default()
}

fn remove_local(t: &TestNode, id: &MessageId) {
    fn walk(dir: &std::path::Path, name: &str) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, name);
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(name))
            {
                std::fs::remove_file(&path).unwrap();
            }
        }
    }
    walk(&t.dir.path().join("node").join("objects"), id.as_str());
}

#[tokio::test(start_paused = true)]
async fn a_device_gets_back_a_message_the_server_evicted_through_the_owner() {
    let endpoints: Arc<dyn Endpoints> = Arc::new(MemoryEndpoints::new());
    let fakes = FakeProviders::new();
    let desktop_spec = spec(NodeClass::Desktop, &fakes, &endpoints);
    let server_spec = spec(NodeClass::Server, &fakes, &endpoints);
    let desktop = test_node_as(&desktop_spec).await.unwrap();
    seed(&desktop, "ada", "INBOX", 2).await;
    let account = add(&desktop, "ada").await;
    let dapi = desktop.node.api();
    until("the desktop's messages", || async {
        ids(&*dapi, &account).await.len() >= 2
    })
    .await;

    let mut server = test_node_as(&server_spec).await.unwrap();
    let answer = confirm_next(&desktop);
    let invite = server.node.server_invite().await.unwrap();
    dapi.adopt_server(&invite.qr, None, std::slice::from_ref(&account))
        .await
        .unwrap();
    answer.await.unwrap();
    within("the adoption", invite.adopted)
        .await
        .unwrap()
        .unwrap();
    server.node.shutdown().await;
    let keystore: MemoryKeystore = server.keystore.clone();
    let node = reopen_as_with_blobs(&server.dir, &keystore, &server_spec, cache())
        .await
        .unwrap();
    drop(std::mem::replace(&mut server.node, node));
    until("the server's lease", || async {
        server.node.leads(&account)
    })
    .await;
    until("the desktop to let go", || async {
        !desktop.node.leads(&account)
    })
    .await;

    fakes
        .server("ada")
        .add(
            "INBOX",
            &message(7, "Arrived on the server"),
            Flags::default(),
        )
        .await;
    let sapi = server.node.api();
    let _ = sapi.sync_now(Some(&account)).await;
    until("the new message on the desktop", || async {
        ids(&*dapi, &account)
            .await
            .iter()
            .any(|(_, s)| s == "Arrived on the server")
    })
    .await;
    let late = ids(&*dapi, &account)
        .await
        .into_iter()
        .find(|(_, s)| s == "Arrived on the server")
        .unwrap()
        .0;

    until("the server to evict it", || async {
        server
            .node
            .maintain_blobs()
            .await
            .unwrap()
            .is_ok_and(|r| r.blobs == 0)
    })
    .await;
    remove_local(&desktop, &late);
    assert_eq!(
        dapi.message_raw(&account, &late).await.unwrap_err(),
        NodeError::Unavailable,
        "nobody holds it now"
    );
    until("the refetched message on the desktop", || async {
        dapi.message_raw(&account, &late).await.is_ok()
    })
    .await;
    let bytes = dapi.message_raw(&account, &late).await.unwrap();
    assert_eq!(skein_core::BlobHash::of(&bytes).to_hex(), late.as_str());
    desktop.node.shutdown().await;
    server.node.shutdown().await;
}
