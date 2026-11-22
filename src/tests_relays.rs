use crate::collect::relays::{parse, read_dir};

const SAMPLE: &str = r#"{"v": 1, "profile": "superon", "ts": 1763820000, "engine": "xray", "min_healthy": 2,
 "ok": 1, "total": 2, "relays": [
  {"name": "netcup-152.53", "addr": "152.53.88.186:443", "ok": true, "ms": 412, "last_ok": 1763820000},
  {"name": "🇳🇱 | Нидерланды #2", "addr": "203.0.113.5:443", "ok": false, "ms": null, "last_ok": null}]}"#;

#[test]
fn relays_parse_sample() {
    let p = parse(SAMPLE).expect("parses");
    assert_eq!(p.profile, "superon");
    assert_eq!((p.ok, p.total, p.min_healthy), (1, 2, 2));
    assert_eq!(p.relays[0].ms, Some(412));
    assert!(!p.relays[1].ok && p.relays[1].ms.is_none() && p.relays[1].last_ok.is_none());
    assert_eq!(p.relays[1].name, "🇳🇱 | Нидерланды #2");
}

#[test]
fn relays_parse_rejects_garbage() {
    assert!(parse("not json").is_none());
    assert!(parse(r#"{"profile": "", "ts": 1, "min_healthy": 1, "ok": 0, "total": 0, "relays": []}"#).is_none());
}

#[test]
fn relays_parse_cuts_long_names() {
    let long = "x".repeat(500);
    let t = SAMPLE.replace("netcup-152.53", &long);
    assert_eq!(parse(&t).unwrap().relays[0].name.chars().count(), 120);
}

#[test]
fn relays_read_dir_skips_broken() {
    let d = std::env::temp_dir().join(format!("relays-test-{}", std::process::id()));
    std::fs::create_dir_all(d.join("superon")).unwrap();
    std::fs::create_dir_all(d.join("broken")).unwrap();
    std::fs::write(d.join("superon/health.json"), SAMPLE).unwrap();
    std::fs::write(d.join("broken/health.json"), "{").unwrap();
    let pools = read_dir(&d);
    std::fs::remove_dir_all(&d).ok();
    assert_eq!(pools.len(), 1);
    assert_eq!(pools[0].profile, "superon");
    assert!(read_dir(&d).is_empty());
}
