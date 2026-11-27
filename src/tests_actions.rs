//! Remote actions: signature and every refusal path, endpoint lists with the actions key, response
//! parsing, result bookkeeping. Keys are generated here from fixed test seeds (never the real keys).

use crate::actions::{run, server_id, valid_unit, Action, Actions, Signed};
use crate::endpoints;
use crate::report::ActionResult;
use crate::send::parse_response;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

const TOKEN: &str = "vah_test_token";
const NOW: i64 = 1_795_000_000;

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// A deterministic test keypair from a label: (signing key, base64 public key).
fn keypair(label: &str) -> (SigningKey, String) {
    let seed: [u8; 32] = Sha256::digest(label.as_bytes()).into();
    let sk = SigningKey::from_bytes(&seed);
    let pk = b64(sk.verifying_key().as_bytes());
    (sk, pk)
}

fn sign(sk: &SigningKey, payload: &str) -> Signed {
    Signed { payload: b64(payload.as_bytes()), sig: b64(&sk.sign(payload.as_bytes()).to_bytes()) }
}

fn action(sk: &SigningKey, id: u64, kind: &str, args: &str) -> Signed {
    let p = format!(
        r#"{{"v":1,"id":{id},"server":"{}","kind":"{kind}","args":{args},"issued":{},"expires":{}}}"#,
        server_id(TOKEN),
        NOW - 10,
        NOW + 600
    );
    sign(sk, &p)
}

fn state_path(name: &str) -> String {
    let p = std::env::temp_dir().join(format!("vaahapp-actions-test-{name}-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p.to_string_lossy().into_owned()
}

fn actions(name: &str, enabled: bool, key: &str) -> Actions {
    let mut a = Actions::new(enabled, TOKEN, &state_path(name));
    a.set_key(Some(key.to_string()));
    a
}

fn units() -> Vec<String> {
    vec!["nginx.service".into(), "logrotate.service".into()]
}

fn reason(r: Result<(u64, Action), (Option<u64>, String)>) -> (Option<u64>, String) {
    r.expect_err("must be rejected")
}

#[test]
fn accepted_kinds() {
    let (sk, pk) = keypair("actions");
    let mut a = actions("kinds", true, &pk);
    assert!(a.active());
    let u = units();
    assert_eq!(a.check(&action(&sk, 1, "reboot", r#"{"at":0}"#), NOW, &u).unwrap(), (1, Action::Reboot { delay: 60 }));
    assert_eq!(a.check(&action(&sk, 2, "reboot", &format!(r#"{{"at":{}}}"#, NOW + 3600)), NOW, &u).unwrap().1, Action::Reboot { delay: 3600 });
    // A time in the past or very soon still waits the minimum 60 s.
    assert_eq!(a.check(&action(&sk, 3, "reboot", &format!(r#"{{"at":{}}}"#, NOW + 5)), NOW, &u).unwrap().1, Action::Reboot { delay: 60 });
    assert_eq!(a.check(&action(&sk, 4, "reboot_cancel", "{}"), NOW, &u).unwrap().1, Action::RebootCancel);
    assert_eq!(a.check(&action(&sk, 5, "updates", "{}"), NOW, &u).unwrap().1, Action::Updates);
    assert_eq!(a.check(&action(&sk, 6, "refresh", "null"), NOW, &u).unwrap().1, Action::Refresh);
    assert_eq!(
        a.check(&action(&sk, 7, "restart", r#"{"unit":"nginx.service"}"#), NOW, &u).unwrap().1,
        Action::Restart { unit: "nginx.service".into() }
    );
    // Failed units are allowed too.
    assert!(a.check(&action(&sk, 8, "restart", r#"{"unit":"logrotate.service"}"#), NOW, &u).is_ok());
}

#[test]
fn rejections() {
    let (sk, pk) = keypair("actions");
    let (other, _) = keypair("someone else");
    let mut a = actions("reject", true, &pk);
    let u = units();
    // Bad signature: signed by another key; and a tampered payload.
    assert!(reason(a.check(&action(&other, 10, "refresh", "{}"), NOW, &u)).1.starts_with("bad signature"));
    let mut t = action(&sk, 11, "refresh", "{}");
    t.payload = action(&sk, 12, "reboot", r#"{"at":0}"#).payload;
    assert_eq!(reason(a.check(&t, NOW, &u)).0, Some(12)); // labelled with the claimed id
    // Wrong server.
    let p = format!(r#"{{"v":1,"id":13,"server":"{}","kind":"refresh","args":{{}},"issued":{},"expires":{}}}"#, server_id("other"), NOW, NOW + 600);
    assert_eq!(reason(a.check(&sign(&sk, &p), NOW, &u)), (Some(13), "wrong server".into()));
    // Version.
    let p = format!(r#"{{"v":2,"id":14,"server":"{}","kind":"refresh","args":{{}},"issued":{},"expires":{}}}"#, server_id(TOKEN), NOW, NOW + 600);
    assert!(reason(a.check(&sign(&sk, &p), NOW, &u)).1.contains("version"));
    // Expired (beyond the 300 s grace) and issued in the future; inside the grace it passes.
    assert!(reason(a.check(&action(&sk, 15, "refresh", "{}"), NOW + 600 + 301, &u)).1.contains("expired"));
    assert!(reason(a.check(&action(&sk, 16, "refresh", "{}"), NOW - 10 - 301, &u)).1.contains("expired"));
    assert!(a.check(&action(&sk, 17, "refresh", "{}"), NOW + 600 + 299, &u).is_ok());
    // Replayed id.
    assert!(a.check(&action(&sk, 20, "refresh", "{}"), NOW, &u).is_ok());
    assert!(reason(a.check(&action(&sk, 20, "refresh", "{}"), NOW, &u)).1.contains("replay"));
    // Unknown kind; it still burns the id.
    assert!(reason(a.check(&action(&sk, 21, "shell", r#"{"cmd":"id"}"#), NOW, &u)).1.contains("unknown kind"));
    assert!(reason(a.check(&action(&sk, 21, "refresh", "{}"), NOW, &u)).1.contains("replay"));
    // Restart: not in the allow-list, bad names, the agent itself, missing unit.
    assert!(reason(a.check(&action(&sk, 22, "restart", r#"{"unit":"sshd.service"}"#), NOW, &u)).1.contains("not allowed"));
    for (id, bad) in [(23, "nginx"), (24, "nginx.service; reboot"), (25, "../x.service"), (26, ".service"), (27, "a b.service")] {
        let args = serde_json::json!({ "unit": bad }).to_string();
        assert_eq!(reason(a.check(&action(&sk, id, "restart", &args), NOW, &u)).1, "bad unit name", "{bad}");
    }
    let mut with_agent = u.clone();
    with_agent.push("vaahapp-agent.service".into());
    assert!(reason(a.check(&action(&sk, 28, "restart", r#"{"unit":"vaahapp-agent.service"}"#), NOW, &with_agent)).1.contains("itself"));
    assert!(reason(a.check(&action(&sk, 29, "restart", "{}"), NOW, &u)).1.contains("bad args"));
    // Bad args for reboot.
    assert!(reason(a.check(&action(&sk, 30, "reboot", r#"{"at":-5}"#), NOW, &u)).1.contains("bad args"));
    assert!(reason(a.check(&action(&sk, 31, "reboot", "{}"), NOW, &u)).1.contains("bad args"));
    assert!(reason(a.check(&action(&sk, 32, "reboot", &format!(r#"{{"at":{}}}"#, NOW + 40 * 86400)), NOW, &u)).1.contains("bad args"));
    assert!(reason(a.check(&action(&sk, 33, "updates", "[1]"), NOW, &u)).1.contains("bad args"));
    // Garbage that names no id.
    let g = Signed { payload: "!!".into(), sig: "??".into() };
    assert_eq!(reason(a.check(&g, NOW, &u)).0, None);
}

#[test]
fn disabled_or_without_key() {
    let (sk, pk) = keypair("actions");
    let mut a = actions("disabled", false, &pk);
    assert!(!a.active());
    let r = reason(a.check(&action(&sk, 40, "refresh", "{}"), NOW, &units()));
    assert_eq!(r.0, Some(40));
    assert!(r.1.contains("disabled"));
    let mut b = Actions::new(true, TOKEN, &state_path("nokey"));
    assert!(!b.active());
    assert!(reason(b.check(&action(&sk, 41, "refresh", "{}"), NOW, &units())).1.contains("no verified actions key"));
}

#[test]
fn handle_and_deliver_results() {
    let (sk, pk) = keypair("actions");
    let path = state_path("results");
    let mut a = Actions::new(true, TOKEN, &path);
    a.set_key(Some(pk.clone()));
    // A refresh runs no command; a forged one is rejected; a replay of the refresh too.
    let (other, _) = keypair("forger");
    let f = a.handle(vec![action(&sk, 50, "refresh", "{}"), action(&other, 51, "refresh", "{}"), action(&sk, 50, "refresh", "{}")], NOW, &units());
    assert!(f.all);
    let res = a.pending_results().unwrap();
    let states: Vec<(u64, &str)> = res.iter().map(|r| (r.id, r.state.as_str())).collect();
    assert_eq!(states, vec![(50, "done"), (51, "rejected"), (50, "rejected")]);
    // Survives a restart (seen ids too), and stays until a report carrying it is accepted.
    let mut b = Actions::new(true, TOKEN, &path);
    b.set_key(Some(pk));
    assert_eq!(b.pending_results().unwrap().len(), 3);
    assert!(reason(b.check(&action(&sk, 50, "refresh", "{}"), NOW, &units())).1.contains("replay"));
    b.ack(&res[..1]);
    let left: Vec<(u64, String)> = b.pending_results().unwrap().iter().map(|r| (r.id, r.state.clone())).collect();
    assert_eq!(left, vec![(51, "rejected".to_string()), (50, "rejected".to_string())]);
    // Oldest first, at most 20 per report.
    for i in 0..30 {
        b.push_result(100 + i, "done", "x", NOW + i as i64);
    }
    let batch = b.pending_results().unwrap();
    assert_eq!(batch.len(), 20);
    assert_eq!(batch[0].id, 51);
    b.ack(&batch);
    assert_eq!(b.pending_results().unwrap().len(), 12);
    // A delivered "running" does not drop a later "done" for the same id.
    let running = ActionResult { id: 7, state: "running".into(), msg: String::new(), ts: NOW };
    b.push_result(7, "running", "", NOW);
    b.push_result(7, "done", "", NOW + 60);
    b.ack(&[running]);
    assert!(b.pending_results().unwrap().iter().any(|r| r.id == 7 && r.state == "done"));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn endpoint_list_actions_key() {
    let (sk, pk) = keypair("endpoints");
    let (_, actions_pk) = keypair("actions");
    let now = 1_795_000_000;
    let list = |extra: &str| {
        sign(&sk, &format!(r#"{{"v":1,"issued":{now},"expires":{},"endpoints":["https://app.vaah.ru/"]{extra}}}"#, now + 86400))
    };
    let raw = |s: Signed| serde_json::to_string(&s).unwrap();
    let without = endpoints::verify(&raw(list("")), &pk, now).unwrap();
    assert_eq!(without.endpoints, vec!["https://app.vaah.ru"]);
    assert_eq!(without.actions_key, None);
    let with = endpoints::verify(&raw(list(&format!(r#","actions_key":"{actions_pk}""#))), &pk, now).unwrap();
    assert_eq!(with.actions_key.as_deref(), Some(actions_pk.as_str()));
    // A malformed key is dropped, the endpoints still count.
    let bad = endpoints::verify(&raw(list(r#","actions_key":"AAAA""#)), &pk, now).unwrap();
    assert_eq!((bad.endpoints.len(), bad.actions_key), (1, None));
    // The key is only trusted through the list signature.
    let (other, _) = keypair("forger");
    let forged = sign(&other, &format!(r#"{{"v":1,"expires":{},"endpoints":["https://x.example"],"actions_key":"{actions_pk}"}}"#, now + 1));
    assert!(endpoints::verify(&raw(forged), &pk, now).is_err());
}

#[test]
fn response_parsing() {
    assert!(parse_response(r#"{"ok":true,"accepted":1}"#).is_empty());
    assert!(parse_response(r#"{"ok":true,"accepted":1,"actions":null}"#).is_empty());
    assert!(parse_response("").is_empty());
    assert!(parse_response("<html>").is_empty());
    let one = parse_response(r#"{"ok":true,"accepted":1,"actions":[{"payload":"cA==","sig":"cw=="},{"bogus":1}]}"#);
    assert_eq!(one, vec![Signed { payload: "cA==".into(), sig: "cw==".into() }]);
    let many: Vec<String> = (0..15).map(|_| r#"{"payload":"cA==","sig":"cw=="}"#.to_string()).collect();
    assert_eq!(parse_response(&format!(r#"{{"ok":true,"actions":[{}]}}"#, many.join(","))).len(), 10);
}

#[test]
fn helpers() {
    assert_eq!(server_id(" vah_x \n"), server_id("vah_x"));
    assert_eq!(server_id("vah_x").len(), 32);
    assert!(valid_unit("php8.3-fpm.service") && valid_unit("postgresql@16-main.service") && valid_unit("a:b.service"));
    assert!(!valid_unit("nginx.socket") && !valid_unit("x/y.service") && !valid_unit(""));
    // systemctl show output of the updates unit.
    assert_eq!(run::finished("ActiveState=active\nResult=success\nExecMainStatus=0\n"), None);
    assert_eq!(run::finished("ActiveState=inactive\nResult=success\nExecMainStatus=0\n").unwrap().0, "done");
    let f = run::finished("ActiveState=failed\nResult=exit-code\nExecMainStatus=100\n").unwrap();
    assert_eq!(f.0, "failed");
    assert!(f.1.contains("100"));
    use crate::collect::sys::parse_virt;
    assert_eq!(parse_virt("kvm\n").as_deref(), Some("kvm"));
    assert_eq!(parse_virt("none\n").as_deref(), Some("none"));
    assert_eq!(parse_virt(""), None);
}

#[test]
fn bench_kind() {
    let (sk, pk) = keypair("actions");
    let mut a = actions("bench", true, &pk);
    let u = units();
    let ok = a.check(&action(&sk, 101, "bench", r#"{"tests":["cpu","disk"]}"#), NOW, &u).unwrap().1;
    assert_eq!(ok, Action::Bench { tests: vec!["disk".into(), "cpu".into()] });
    assert!(reason(a.check(&action(&sk, 102, "bench", r#"{"tests":["rm"]}"#), NOW, &u)).1.contains("unknown test"));
    assert!(reason(a.check(&action(&sk, 103, "bench", r#"{"tests":[]}"#), NOW, &u)).1.contains("no tests"));
    assert!(reason(a.check(&action(&sk, 104, "bench", "{}"), NOW, &u)).1.contains("bad args: tests"));
}
