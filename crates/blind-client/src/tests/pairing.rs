use super::*;

const INVITE: &[u8] = b"peleda-invite:v1:pair-address-and-secret";

async fn run(
    invite: &mut CodeInvite,
    join: &mut CodeJoin,
) -> (Result<Option<Vec<u8>>, ClientError>, InviteStep) {
    join.hello().await.unwrap();
    assert_eq!(invite.step().await.unwrap(), InviteStep::Waiting);
    let got = join.poll().await.map(|o| o.map(|z| z.to_vec()));
    let step = invite.step().await.unwrap();
    (got, step)
}

#[tokio::test]
async fn a_short_code_finds_the_sealed_invite() {
    let w = world().await;
    let mut invite = open_invite(&w, INVITE).await;
    let code = invite.code();
    assert_eq!(code.len(), 8 + 2 + 8);
    let mut join = invite_and_join(&w, &code).await.unwrap();
    let (got, step) = run(&mut invite, &mut join).await;
    assert_eq!(got.unwrap().unwrap(), INVITE);
    assert!(delivered(step));
    plaintext_absent(&w, INVITE);
    let mut again = invite_and_join(&w, &code).await.unwrap();
    assert_eq!(
        again.hello().await,
        Err(ClientError::CodeRejected),
        "a delivered code is used up"
    );
}

#[tokio::test]
async fn a_wrong_secret_fails_once_and_kills_the_code() {
    let w = world().await;
    let mut invite = open_invite(&w, INVITE).await;
    let code = invite.code().to_string();
    let last = code.chars().last().unwrap();
    let wrong = format!(
        "{}{}",
        &code[..code.len() - 1],
        if last == '0' { '1' } else { '0' }
    );
    let mut join = invite_and_join(&w, &wrong).await.unwrap();
    join.hello().await.unwrap();
    assert_eq!(invite.step().await.unwrap(), InviteStep::Waiting);
    assert_eq!(join.poll().await, Err(ClientError::CodeRejected));
    assert_eq!(invite.step().await.unwrap(), InviteStep::Failed);
    let mut right = invite_and_join(&w, &code).await.unwrap();
    assert_eq!(right.hello().await, Err(ClientError::CodeRejected));
}

#[tokio::test]
async fn a_joiner_that_never_confirms_burns_the_code_after_a_minute() {
    let w = world().await;
    let mut invite = open_invite(&w, INVITE).await;
    let code = invite.code().to_string();
    let mut join = invite_and_join(&w, &code).await.unwrap();
    join.hello().await.unwrap();
    assert_eq!(invite.step().await.unwrap(), InviteStep::Waiting);
    w.advance(crate::pairing::CONFIRM_MS);
    assert_eq!(invite.step().await.unwrap(), InviteStep::Waiting);
    w.advance(1);
    assert_eq!(invite.step().await.unwrap(), InviteStep::Failed);
    assert_eq!(join.poll().await, Err(ClientError::CodeRejected));
}

#[tokio::test]
async fn a_squatter_binds_the_slot_and_only_burns_the_code() {
    let w = world().await;
    let mut invite = open_invite(&w, INVITE).await;
    let code = invite.code().to_string();
    let (locator, _) = rowboat_blind::code::parse_code(&code).unwrap();
    let squatter = crate::Joiner::connect(
        w.transport.clone(),
        REALM,
        locator,
        w.clock.clone(),
        counter_random(5),
    )
    .await
    .unwrap();
    squatter.post(b"not a hello".to_vec()).await.unwrap();
    let mut join = invite_and_join(&w, &code).await.unwrap();
    assert_eq!(join.hello().await, Err(ClientError::CodeRejected));
    assert_eq!(invite.step().await.unwrap(), InviteStep::Failed);
}

#[tokio::test]
async fn codes_expire_on_the_inviters_clock() {
    let w = world().await;
    let mut invite = open_invite(&w, INVITE).await;
    let code = invite.code().to_string();
    w.advance(10 * 60_000);
    assert_eq!(invite.step().await.unwrap(), InviteStep::Failed);
    let mut join = invite_and_join(&w, &code).await.unwrap();
    assert_eq!(join.hello().await, Err(ClientError::CodeRejected));
}

#[tokio::test]
async fn brute_force_of_locators_finds_nothing() {
    let w = world().await;
    let invite = open_invite(&w, INVITE).await;
    let real = rowboat_blind::code::parse_code(&invite.code()).unwrap().0;
    let random = counter_random(1234);
    let mut found = 0;
    for i in 0..300u32 {
        let mut loc = [0u8; 5];
        random(&mut loc);
        if loc == real {
            continue;
        }
        let code = rowboat_blind::code::format_code(&loc, &[i as u8 & 31; 8]);
        let mut join = invite_and_join(&w, &code).await.unwrap();
        if join.hello().await.is_ok() {
            found += 1;
        }
    }
    assert_eq!(found, 0, "no guessed locator reaches a slot");
}

#[tokio::test]
async fn bad_codes_and_params_are_refused() {
    let w = world().await;
    assert_eq!(
        invite_and_join(&w, "not a code").await.unwrap_err(),
        ClientError::CodeRejected
    );
    assert_eq!(
        invite_and_join(&w, "ZZZZZZZZ-ZZZ").await.unwrap_err(),
        ClientError::CodeRejected
    );
    let c = w.client(&w.laptop).await;
    assert_eq!(
        CodeInvite::open(
            c.clone(),
            &vec![0; crate::pairing::MAX_INVITE + 1],
            params()
        )
        .await
        .unwrap_err(),
        ClientError::TooLarge
    );
    let mut p = params();
    p.secret_chars = 5;
    assert_eq!(
        CodeInvite::open(c, INVITE, p).await.unwrap_err(),
        ClientError::CodeRejected
    );
}

#[tokio::test]
async fn a_hello_whose_reply_was_lost_is_sent_again_and_the_code_still_works() {
    let w = world().await;
    let mut invite = open_invite(&w, INVITE).await;
    let code = invite.code().to_string();
    let mut join = invite_and_join(&w, &code).await.unwrap();
    let mut first = true;
    w.faulty.set(move |b| match b {
        Body::Post { .. } if first => {
            first = false;
            Fault::LoseReply
        }
        _ => Fault::Pass,
    });
    assert_eq!(join.hello().await, Err(ClientError::Unreachable));
    join.hello().await.unwrap();
    w.faulty.clear();
    assert_eq!(invite.step().await.unwrap(), InviteStep::Waiting);
    assert_eq!(
        join.poll().await.unwrap().map(|z| z.to_vec()),
        Some(INVITE.to_vec())
    );
    assert_eq!(invite.step().await.unwrap(), InviteStep::Delivered);
}
