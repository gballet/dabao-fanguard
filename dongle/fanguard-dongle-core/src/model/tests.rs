//! Checks the Rust code against vectors written by `model/export.py`: for
//! each request of a few synthetic hosts, the window and the score must be
//! exactly the Python reference's.

use super::features::{fnv1a, Extractor, Outcome, Req, N_FIELDS, W};
use super::net::Net;

const VECTORS: &str = include_str!("../../model/vectors.txt");
const BLOB: &[u8] = include_bytes!("../../model/model.bin");

fn outcome(s: &str) -> Outcome {
    match s {
        "1" => Outcome::Approved,
        "2" => Outcome::Denied,
        _ => Outcome::Timeout,
    }
}

#[test]
fn matches_python_reference() {
    let net = Net::parse(BLOB).expect("blob parses");
    let mut ex = Extractor::new();
    let mut win = [[0i32; N_FIELDS]; W];
    let mut n = 0;
    let mut text = String::new();
    for line in VECTORS.lines() {
        if line == "#req" {
            text.clear();
            continue;
        }
        let Some(rest) = line.strip_prefix("#end ") else {
            text.push_str(line);
            text.push('\n');
            continue;
        };
        let kv: std::collections::HashMap<&str, &str> =
            rest.split(' ').filter_map(|p| p.split_once('=')).collect();
        if kv["reset"] == "1" {
            ex.reset();
        }
        let req = Req::parse(text.as_bytes()).expect("request parses");
        let tok = ex.token(&req);
        ex.window(&tok, &mut win);
        let flat: Vec<String> = win.iter().flat_map(|r| r.iter().map(|v| v.to_string())).collect();
        let flat = flat.join(",");
        if let Some(full) = kv.get("win") {
            assert_eq!(&flat, full, "window of request {n}");
        }
        if fnv1a(flat.as_bytes()).to_string() != kv["winh"] {
            panic!("window of request {n} differs:\nWIN {flat}");
        }
        assert_eq!(net.score(&win).to_string(), kv["score"], "score of request {n}");
        ex.commit(tok, outcome(kv["outcome"]), kv["lat_ms"].parse().unwrap());
        n += 1;
    }
    assert!(n > 100, "only {n} requests checked");
}
