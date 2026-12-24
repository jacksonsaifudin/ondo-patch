//! SHA-256 and canonical JSON hashing, with no dependencies.
//!
//! Two things are bound by hash:
//! - an approved rule: approval stamps `approved_hash` over the rule
//!   body, so editing the file afterwards is detected instead of
//!   silently changing what was approved;
//! - a tool call at the gate: evidence is issued for one exact
//!   tool + arguments document, not for a similar one.
//!
//! Canonical form: object keys sorted, no whitespace, strings escaped
//! the same way everywhere, numbers in canonical decimal form
//! (100, 100.0, and 1e2 are one value and hash as one).
//! Reformatting a document (key order, indentation) does not change
//! its hash; changing any value does.

use crate::json::{canonical_number, escape_string, Value};

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-256 digest of `data` as lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// SHA-256 digest of `data` as raw bytes.
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = Vec::with_capacity(data.len() + 72);
    message.extend_from_slice(data);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in message.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut digest = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

/// Deterministic serialization for hashing: sorted object keys, no
/// whitespace. Array order is significant and kept.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    // Explicit stack, not recursion: a hand-built Value nested
    // 200,000 deep must hash, not overflow the stack and abort.
    enum Task<'a> {
        Value(&'a Value),
        Text(&'static str),
        Key(&'a str),
    }
    let mut stack = vec![Task::Value(value)];
    while let Some(task) = stack.pop() {
        match task {
            Task::Text(text) => out.push_str(text),
            Task::Key(key) => {
                escape_string(key, out);
                out.push(':');
            }
            Task::Value(value) => match value {
                Value::Null => out.push_str("null"),
                Value::Bool(true) => out.push_str("true"),
                Value::Bool(false) => out.push_str("false"),
                Value::Number(n) => out.push_str(&canonical_number(n)),
                Value::String(s) => escape_string(s, out),
                Value::Array(items) => {
                    stack.push(Task::Text("]"));
                    for (i, item) in items.iter().enumerate().rev() {
                        stack.push(Task::Value(item));
                        if i > 0 {
                            stack.push(Task::Text(","));
                        }
                    }
                    out.push('[');
                }
                Value::Object(entries) => {
                    let mut sorted: Vec<&(String, Value)> = entries.iter().collect();
                    sorted.sort_by(|a, b| a.0.cmp(&b.0));
                    stack.push(Task::Text("}"));
                    for (i, (key, val)) in sorted.iter().enumerate().rev() {
                        stack.push(Task::Value(val));
                        stack.push(Task::Key(key));
                        if i > 0 {
                            stack.push(Task::Text(","));
                        }
                    }
                    out.push('{');
                }
            },
        }
    }
}

/// `sha256:<hex>` over the canonical form of a JSON document.
pub fn hash_document(value: &Value) -> String {
    format!("sha256:{}", sha256_hex(canonical_json(value).as_bytes()))
}

/// Fields excluded from the approval hash: the hash itself, the
/// lifecycle status word (candidate/approved/revoked transitions are
/// recorded separately), and the revocation record (a legitimate
/// later step that must not invalidate the approval stamp).
/// Everything else — tool, scope, match, action, expiry, proposer,
/// approver, approval time, template, description — is covered, so
/// changing what was approved, or who approved it, breaks the hash.
const HASH_EXCLUDED: &[&str] = &[
    "approved_hash",
    "status",
    "revoked_by",
    "revoked_at",
    "revoke_reason",
];

/// Hash of a rule document as approved. See [`HASH_EXCLUDED`].
pub fn rule_approval_hash(doc: &Value) -> String {
    let filtered = match doc {
        Value::Object(entries) => Value::Object(
            entries
                .iter()
                .filter(|(key, _)| !HASH_EXCLUDED.contains(&key.as_str()))
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    };
    hash_document(&filtered)
}

/// True for `sha256:` followed by 64 lowercase hex digits.
pub fn valid_hash(text: &str) -> bool {
    match text.strip_prefix("sha256:") {
        Some(hex) => {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        None => false,
    }
}

/// Constant-time equality for hash strings, so a forged hash cannot
/// be probed byte by byte through timing. Lengths are public.
pub fn hash_equal(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}
