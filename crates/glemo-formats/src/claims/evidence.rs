use super::ctx::{At, Ctx};
use super::scalar;
use super::types::{AttestationMode, AttestorRole, Digest, TrustLevel};
use crate::Code;
use crate::json::Value;
use alloc::string::String;
use alloc::vec::Vec;

/// One element of `evidence[]` (profile section 2.5.1): a single verified source.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Evidence {
    /// The identifier, unique within the receipt, `ev-` and one to three digits.
    pub id: String,
    /// How the source was attested.
    pub attestation_mode: AttestationMode,
    /// The assurance the attestation gives, consistent with the mode (profile section 2.6.5).
    pub trust_level: TrustLevel,
    /// The hash of the attestation statement.
    pub attestation_hash: Digest,
    /// The hash of the redacted transcript, repeated for human readers.
    pub transcript_hash: Option<Digest>,
    /// The attestors that signed the statement, one per signature.
    pub attestors: Vec<Attestor>,
    /// The origin of the data.
    pub source: Source,
    /// When the session ended, in NumericDate seconds.
    pub observed_at: u64,
    /// The values the policy read, each as a path and the digest of its disclosure.
    pub selectors: Vec<Selector>,
}

/// One element of `evidence[].attestors[]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attestor {
    /// The role of the attestor.
    pub role: AttestorRole,
    /// The `kid` of its signing key.
    pub kid: String,
    /// The operator running it.
    pub operator: String,
    /// The trusted execution environment it runs in.
    pub tee: Tee,
    /// The hash of its complete signed statement.
    pub signed_statement_hash: Digest,
}

/// `evidence[].attestors[].tee`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tee {
    /// The platform, such as `aws-nitro`, `gcp-tdx` or `none`; values of later minor versions are kept as written.
    pub platform: String,
    /// The hash of the measurements; absent only when the platform is `none`.
    pub measurement_hash: Option<Digest>,
}

/// `evidence[].source`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Source {
    /// The lowercase DNS name of the origin.
    pub host: String,
    /// The hash of the certificate chain.
    pub cert_chain_hash: Digest,
    /// The hashes of the signed certificate timestamps, possibly none.
    pub sct_hashes: Vec<Digest>,
    /// The API that served the data; present exactly in `api` mode.
    pub api: Option<SourceApi>,
    /// The signing domain of the message; present exactly in `dkim` mode.
    pub dkim: Option<SourceDkim>,
}

/// `evidence[].source.api`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SourceApi {
    /// The provider of the API.
    pub provider: String,
    /// The endpoint, as the provider names it.
    pub endpoint_id: String,
}

/// `evidence[].source.dkim`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SourceDkim {
    /// The signing domain.
    pub domain: String,
    /// The DKIM selector.
    pub selector: String,
    /// The hash of the signing key.
    pub key_hash: Digest,
}

/// One element of `evidence[].selectors[]`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Selector {
    /// The path of the value in the source document, in the JSONPath subset of profile section 2.7.2.
    pub path: String,
    /// `integer`, `string`, `boolean` or `null`; values of later minor versions are kept as written.
    pub value_type: String,
    /// The digests of the disclosure of the value, with any decoys.
    pub digests: Vec<Digest>,
}

impl Ctx {
    pub(super) fn evidence(&mut self, value: &Value, at: &At<'_>) -> Option<Evidence> {
        let members = self.object(value, at)?;
        let id = self.field(members, "id", at, |ctx, value, at| {
            ctx.matching(
                value,
                at,
                scalar::is_evidence_id,
                "must match ^ev-[0-9]{1,3}$",
            )
        });
        let mode = self.field(members, "attestation_mode", at, |ctx, value, at| {
            ctx.choice(value, at, AttestationMode::from_text)
        });
        let level = self.field(members, "trust_level", at, |ctx, value, at| {
            ctx.choice(value, at, TrustLevel::from_text)
        });
        let attestation_hash = self.field(members, "attestation_hash", at, Self::digest);
        let transcript_hash = self.optional(members, "transcript_hash", at, Self::digest);
        let attestors = self.field(members, "attestors", at, |ctx, value, at| {
            ctx.list(value, at, 1, Self::attestor)
        });
        let source = self.field(members, "source", at, Self::source);
        let observed_at = self.field(members, "observed_at", at, Self::natural);
        let selectors = self.field(members, "selectors", at, |ctx, value, at| {
            ctx.list(value, at, 1, Self::selector)
        });
        if let (Some(mode), Some(source)) = (mode, &source) {
            let at_source = at.key("source");
            self.source_matches_mode(mode, source, &at_source);
        }
        if let (Some(mode), Some(level)) = (mode, level) {
            if !mode.permits(level) {
                self.fail(
                    Code::TrustLevelInconsistent,
                    &at.key("trust_level"),
                    "the attestation mode cannot produce this trust level",
                );
            }
        }
        if let (Some(mode), Some(attestors)) = (mode, &attestors) {
            if let Some(detail) = attestor_set_violation(mode, attestors) {
                self.fail(Code::AttestorSet, &at.key("attestors"), detail);
            }
        }
        Some(Evidence {
            id: id?,
            attestation_mode: mode?,
            trust_level: level?,
            attestation_hash: attestation_hash?,
            transcript_hash: transcript_hash?,
            attestors: attestors?,
            source: source?,
            observed_at: observed_at?,
            selectors: selectors?,
        })
    }

    fn source_matches_mode(&mut self, mode: AttestationMode, source: &Source, at: &At<'_>) {
        let api = (mode == AttestationMode::Api, source.api.is_some());
        match api {
            (true, false) => self.schema(&at.key("api"), "required in api mode"),
            (false, true) => self.schema(&at.key("api"), "allowed only in api mode"),
            _ => {}
        }
        let dkim = (mode == AttestationMode::Dkim, source.dkim.is_some());
        match dkim {
            (true, false) => self.schema(&at.key("dkim"), "required in dkim mode"),
            (false, true) => self.schema(&at.key("dkim"), "allowed only in dkim mode"),
            _ => {}
        }
    }

    fn attestor(&mut self, value: &Value, at: &At<'_>) -> Option<Attestor> {
        let members = self.object(value, at)?;
        let role = self.field(members, "role", at, |ctx, value, at| {
            ctx.choice(value, at, AttestorRole::from_text)
        });
        let kid = self.field(members, "kid", at, Self::kid);
        let operator = self.field(members, "operator", at, Self::text);
        let tee = self.field(members, "tee", at, Self::tee);
        let signed_statement_hash = self.field(members, "signed_statement_hash", at, Self::digest);
        Some(Attestor {
            role: role?,
            kid: kid?,
            operator: operator?,
            tee: tee?,
            signed_statement_hash: signed_statement_hash?,
        })
    }

    fn tee(&mut self, value: &Value, at: &At<'_>) -> Option<Tee> {
        let members = self.object(value, at)?;
        let platform = self.field(members, "platform", at, Self::text);
        let measurement_hash = if platform.as_deref() == Some("none") {
            self.optional(members, "measurement_hash", at, Self::digest)
        } else {
            self.field(members, "measurement_hash", at, Self::digest)
                .map(Some)
        };
        Some(Tee {
            platform: platform?,
            measurement_hash: measurement_hash?,
        })
    }

    fn source(&mut self, value: &Value, at: &At<'_>) -> Option<Source> {
        let members = self.object(value, at)?;
        let host = self.field(members, "host", at, Self::dns_name);
        let cert_chain_hash = self.field(members, "cert_chain_hash", at, Self::digest);
        let sct_hashes = self.field(members, "sct_hashes", at, |ctx, value, at| {
            ctx.digests(value, at, 0)
        });
        let api = self.optional(members, "api", at, Self::source_api);
        let dkim = self.optional(members, "dkim", at, Self::source_dkim);
        Some(Source {
            host: host?,
            cert_chain_hash: cert_chain_hash?,
            sct_hashes: sct_hashes?,
            api: api?,
            dkim: dkim?,
        })
    }

    fn source_api(&mut self, value: &Value, at: &At<'_>) -> Option<SourceApi> {
        let members = self.object(value, at)?;
        let provider = self.field(members, "provider", at, Self::text);
        let endpoint_id = self.field(members, "endpoint_id", at, Self::text);
        Some(SourceApi {
            provider: provider?,
            endpoint_id: endpoint_id?,
        })
    }

    fn source_dkim(&mut self, value: &Value, at: &At<'_>) -> Option<SourceDkim> {
        let members = self.object(value, at)?;
        let domain = self.field(members, "domain", at, Self::dns_name);
        let selector = self.field(members, "selector", at, Self::text);
        let key_hash = self.field(members, "key_hash", at, Self::digest);
        Some(SourceDkim {
            domain: domain?,
            selector: selector?,
            key_hash: key_hash?,
        })
    }

    fn selector(&mut self, value: &Value, at: &At<'_>) -> Option<Selector> {
        let members = self.object_with_digests(value, at)?;
        if members.contains_key("value") {
            self.schema(
                &at.key("value"),
                "a value is disclosed only through the digests of _sd",
            );
        }
        let path = self.field(members, "path", at, |ctx, value, at| {
            ctx.matching(
                value,
                at,
                scalar::is_selector_path,
                "must be a path of the JSONPath subset of profile section 2.7.2",
            )
        });
        let value_type = self.field(members, "type", at, Self::text);
        let digests = self.field(members, "_sd", at, |ctx, value, at| {
            ctx.payload_digests(value, at, 1)
        });
        Some(Selector {
            path: path?,
            value_type: value_type?,
            digests: digests?,
        })
    }
}

fn attestor_set_violation(mode: AttestationMode, attestors: &[Attestor]) -> Option<&'static str> {
    match (mode.sole_role(), attestors) {
        (Some(role), attestors) => attestors
            .iter()
            .any(|attestor| attestor.role != role)
            .then_some("every attestor of this mode has the role of the mode"),
        (None, [first, second]) => {
            let roles = (first.role, second.role);
            if !matches!(
                roles,
                (AttestorRole::K, AttestorRole::T) | (AttestorRole::T, AttestorRole::K)
            ) {
                Some("a two-attestor set is exactly one K and one T")
            } else if first.tee.platform == "none" || second.tee.platform == "none" {
                Some("both attestors of a two-attestor set run in a trusted execution environment")
            } else if first.operator == second.operator {
                Some("the two attestors must have different operators")
            } else if first.tee.platform == second.tee.platform {
                Some("the two attestors must run on different platforms")
            } else {
                None
            }
        }
        (None, _) => Some("a two-attestor set is exactly one K and one T"),
    }
}
