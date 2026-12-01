//! Status list tokens for the tests, really signed with the public test keys and holding a real zlib list.

use super::b64;
use super::bundle::{Signer, canonical};
use miniz_oxide::deflate::compress_to_vec_zlib;
use serde_json::{Value, json};

pub(crate) const TYP: &str = "statuslist+jwt";
pub(crate) const ENTRIES: u64 = 262_144;
pub(crate) const LIFETIME: u64 = 86_400;

/// The claims of a token and the entries that differ from `VALID`.
#[derive(Clone)]
pub(crate) struct Token {
    pub(crate) sub: String,
    pub(crate) iat: u64,
    pub(crate) exp: u64,
    pub(crate) ttl: Option<u64>,
    pub(crate) entries: u64,
    pub(crate) set: Vec<(u64, u8)>,
    pub(crate) raw_list: Option<String>,
}

/// A protected header and the key that signs under it: tests forge headers by setting the three independently.
pub(crate) struct Signing<'a> {
    pub(crate) alg: &'static str,
    pub(crate) kid: String,
    pub(crate) signer: &'a Signer,
}

impl<'a> Signing<'a> {
    pub(crate) fn honest(signer: &'a Signer) -> Self {
        Self {
            alg: signer.alg,
            kid: signer.kid.clone(),
            signer,
        }
    }

    pub(crate) fn kid(mut self, kid: &str) -> Self {
        self.kid = kid.to_owned();
        self
    }

    pub(crate) fn alg(mut self, alg: &'static str) -> Self {
        self.alg = alg;
        self
    }

    fn header(&self) -> Value {
        json!({"alg": self.alg, "kid": self.kid, "typ": TYP})
    }
}

impl Token {
    pub(crate) fn new(sub: &str, iat: u64) -> Self {
        Self {
            sub: sub.to_owned(),
            iat,
            exp: iat + LIFETIME,
            ttl: None,
            entries: ENTRIES,
            set: Vec::new(),
            raw_list: None,
        }
    }

    pub(crate) fn exp(mut self, exp: u64) -> Self {
        self.exp = exp;
        self
    }

    pub(crate) fn ttl(mut self, ttl: Option<u64>) -> Self {
        self.ttl = ttl;
        self
    }

    pub(crate) fn sub(mut self, sub: &str) -> Self {
        self.sub = sub.to_owned();
        self
    }

    pub(crate) fn iat(mut self, iat: u64) -> Self {
        self.iat = iat;
        self
    }

    pub(crate) fn entries(mut self, entries: u64) -> Self {
        self.entries = entries;
        self
    }

    /// The text of `lst`, as it is, in place of the list that `with` describes.
    pub(crate) fn raw_list(mut self, lst: &str) -> Self {
        self.raw_list = Some(lst.to_owned());
        self
    }

    pub(crate) fn with(mut self, idx: u64, value: u8) -> Self {
        self.set.push((idx, value));
        self
    }

    /// The base64url of the zlib stream of the list: two bits per entry, least significant bits first.
    fn lst(&self) -> String {
        let bytes = usize::try_from(self.entries >> 2).expect("a small list");
        let mut list = vec![0_u8; bytes];
        for (idx, value) in &self.set {
            let at = usize::try_from(idx >> 2).expect("an index that fits");
            if let Some(byte) = list.get_mut(at) {
                *byte |= value << ((idx & 3) << 1);
            }
        }
        b64(&compress_to_vec_zlib(&list, 6))
    }

    pub(crate) fn claims(&self) -> Value {
        let mut claims = json!({
            "sub": self.sub,
            "iat": self.iat,
            "exp": self.exp,
            "status_list": {"bits": 2, "lst": self.raw_list.clone().unwrap_or_else(|| self.lst())}
        });
        if let Some(ttl) = self.ttl {
            claims["ttl"] = ttl.into();
        }
        claims
    }

    /// The compact JWT of the standard, signed with `ES256`.
    pub(crate) fn compact(&self, signer: &Signer) -> Vec<u8> {
        self.compact_with(&Signing::honest(signer))
    }

    pub(crate) fn compact_with(&self, signing: &Signing<'_>) -> Vec<u8> {
        let header = b64(&serde_json::to_vec(&signing.header()).expect("JSON"));
        let payload = b64(&serde_json::to_vec(&self.claims()).expect("JSON"));
        let input = format!("{header}.{payload}");
        let signature = b64(&signing.signer.sign(input.as_bytes()));
        format!("{input}.{signature}").into_bytes()
    }

    /// The JWS General object of the profile, signed with `ES256` and then `ML-DSA-65`.
    pub(crate) fn general(&self, es256: &Signer, ml_dsa: &Signer) -> Vec<u8> {
        self.general_with(&Signing::honest(es256), &Signing::honest(ml_dsa))
    }

    pub(crate) fn general_with(&self, first: &Signing<'_>, second: &Signing<'_>) -> Vec<u8> {
        let mut claims = self.claims();
        claims["sig_policy"] = json!({
            "signers": [
                {"alg": first.alg, "kid": first.kid},
                {"alg": second.alg, "kid": second.kid}
            ]
        });
        let payload = b64(&canonical(&claims));
        let entries: Vec<Value> = [first, second]
            .iter()
            .map(|signing| {
                let protected = b64(&canonical(&signing.header()));
                let signature = signing
                    .signer
                    .sign(format!("{protected}.{payload}").as_bytes());
                json!({"protected": protected, "signature": b64(&signature)})
            })
            .collect();
        serde_json::to_vec(&json!({"payload": payload, "signatures": entries})).expect("JSON")
    }
}

/// `token` with the signature at `index` replaced by `change(signature)`; a compact token has the one signature.
pub(crate) fn map_signature(
    token: &[u8],
    index: usize,
    change: impl FnOnce(Vec<u8>) -> Vec<u8>,
) -> Vec<u8> {
    if token.first() == Some(&b'{') {
        let mut object: Value = serde_json::from_slice(token).expect("a General token");
        let current = super::b64_decode(
            object["signatures"][index]["signature"]
                .as_str()
                .expect("a signature"),
        );
        object["signatures"][index]["signature"] = b64(&change(current)).into();
        serde_json::to_vec(&object).expect("JSON")
    } else {
        let text = core::str::from_utf8(token).expect("text");
        let (input, signature) = text.rsplit_once('.').expect("a compact token");
        let signature = b64(&change(super::b64_decode(signature)));
        format!("{input}.{signature}").into_bytes()
    }
}

/// `token` with one bit of the first byte of the signature at `index` changed, which is the `r` of `ES256`.
pub(crate) fn corrupt(token: &[u8], index: usize) -> Vec<u8> {
    map_signature(token, index, |mut signature| {
        signature[0] ^= 1;
        signature
    })
}
