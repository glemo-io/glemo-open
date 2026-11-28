use super::ctx::{At, Ctx, DEFAULT_MAX_SKEW, Finding};
use super::scalar;
use super::types::{Digest, PayeeResult, ProofKind, StatusVia};
use crate::json::Value;
use alloc::string::String;
use alloc::vec::Vec;

/// The `prev` claim (profile section 2.4): the earlier receipt of the same transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Prev {
    /// The `jti` of the earlier receipt.
    pub jti: String,
    /// The SHA-256 of the payload bytes of the earlier receipt.
    pub payload_hash: Digest,
}

/// The `status` claim (profile section 2.5.6).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StatusList {
    /// The index of the receipt in the status list.
    pub idx: u64,
    /// The https URI of the status list.
    pub uri: String,
}

/// One element of `nullifiers[]` (profile section 2.5.5).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Nullifier {
    /// The uniqueness domain, such as `invoice`.
    pub domain: String,
    /// The nullifier value.
    pub value: Digest,
    /// The identifier of the sparse Merkle tree.
    pub set_id: String,
    /// The version of the tree after the insertion.
    pub set_version: u64,
    /// The root of the tree after the insertion.
    pub set_root: Digest,
    /// Whether this receipt inserted the nullifier or only proved its absence.
    pub proof_kind: ProofKind,
}

/// The `mandate` claim of an authorization receipt (profile section 2.5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Mandate {
    /// The hash of the mandate that was used.
    pub mandate_hash: Digest,
    /// The `jti` of the mandate.
    pub jti: String,
    /// The hash of the root mandate of the chain.
    pub root_hash: Digest,
    /// The hashes of the ancestors, from the root to the direct parent.
    pub chain: Vec<Digest>,
    /// The hash of the key-binding token presented with this use.
    pub kb_jwt_hash: Digest,
    /// The nonce the authorization service issued.
    pub nonce: String,
    /// Which use of the mandate this is; 0 only when the mandate itself was invalid.
    pub use_index: u64,
    /// The log leaf that recorded the consumption; absent exactly when `use_index` is 0.
    pub consume_leaf: Option<ConsumeLeaf>,
    /// The facts the mandate required, each already met.
    pub facts_checked: Vec<FactChecked>,
    /// The status each mandate of the chain had when the authorization service read it.
    pub status_evidence: Vec<StatusEvidence>,
}

/// `mandate.consume_leaf`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConsumeLeaf {
    /// The identifier of the log.
    pub log_id: String,
    /// The hash of the leaf.
    pub leaf_hash: Digest,
}

/// One element of `mandate.facts_checked[]`; its outcome is always `MET`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FactChecked {
    /// The hash of the policy that checked the fact.
    pub policy_hash: Digest,
}

/// One element of `mandate.status_evidence[]`; the state it records is always `VALID`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StatusEvidence {
    /// The mandate the entry is about.
    pub mandate_hash: Digest,
    /// The URI of the status list that was read.
    pub list_uri: String,
    /// The index of the mandate in the list.
    pub idx: u64,
    /// The generation time of the token that was read.
    pub token_iat: u64,
    /// When the authorization service read it.
    pub fetched_at: u64,
    /// How the state was obtained.
    pub via: StatusVia,
}

/// The `authorization` claim of an authorization receipt (profile section 2.5.9): what was authorized.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Authorization {
    /// The position of the `authorization_details` entry that was used.
    pub ad_index: u64,
    /// The verb that is executed.
    pub action: String,
    /// The amount in minor units of `currency`.
    pub amount: u64,
    /// The ISO 4217 currency code.
    pub currency: String,
    /// The salted hash of the counterparty identifier.
    pub counterparty_id_hash: Digest,
    /// The URI of the place the action takes effect.
    pub location: String,
    /// The hash of the cart or instruction the agent presented.
    pub cart_hash: Option<Digest>,
    /// The total of the mandate after this action.
    pub cumulative_after: u64,
    /// The number of uses after this action.
    pub count_after: u64,
}

/// The `payee_check` claim (profile section 2.5.9): the beneficiary check the executor made.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PayeeCheck {
    /// The check scheme, such as `eu-vop` or `none`; schemes of later minor versions are kept as written.
    pub scheme: String,
    /// The result; `not_available` whenever the scheme is `none`.
    pub result: PayeeResult,
    /// Who made the check.
    pub checked_by: String,
    /// When, in NumericDate seconds.
    pub checked_at: u64,
}

/// The `sca` claim (profile section 2.5.9): the strong authentication someone else performed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Sca {
    /// Who authenticated.
    pub performed_by: String,
    /// The method used.
    pub method: String,
    /// When, in NumericDate seconds.
    pub ts: u64,
    /// The hash of the dynamic linking data.
    pub dynamic_linking_hash: Option<Digest>,
}

/// The `executor` claim (profile section 2.5.9): who carries the action out.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Executor {
    /// The URI of the executor.
    pub id: String,
    /// The `kid` of its co-signing key.
    pub kid: Option<String>,
    /// Always `true`: the execution receipt must carry the executor's co-signature.
    pub cosign_required: bool,
}

/// The `terms` claim (profile section 2.5.9): the contractual framework of the receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Terms {
    /// The identifier of the rulebook.
    pub rulebook_id: String,
    /// Its version.
    pub version: String,
    /// The hash of its canonical text.
    pub hash: Digest,
}

macro_rules! standalone {
    ($type:ident, $reader:ident, $what:literal) => {
        impl $type {
            #[doc = concat!("Validates `value` as ", $what, ", as a disclosure of it would carry it.")]
            ///
            /// # Errors
            ///
            /// Returns every violation of the rules of the profile, with paths relative to `value`.
            pub fn from_value(value: &Value) -> Result<Self, Vec<Finding>> {
                let mut ctx = Ctx::new(DEFAULT_MAX_SKEW);
                let outcome = ctx.$reader(value, &At::ROOT);
                ctx.finish_with(outcome)
            }
        }
    };
}

standalone!(Authorization, authorization, "an `authorization` claim");

impl Ctx {
    pub(super) fn prev(&mut self, value: &Value, at: &At<'_>) -> Option<Prev> {
        let members = self.object(value, at)?;
        let jti = self.field(members, "jti", at, Self::uuid);
        let payload_hash = self.field(members, "payload_hash", at, Self::digest);
        Some(Prev {
            jti: jti?,
            payload_hash: payload_hash?,
        })
    }

    pub(super) fn status(&mut self, value: &Value, at: &At<'_>) -> Option<StatusList> {
        let members = self.object(value, at)?;
        self.field(members, "status_list", at, |ctx, value, at| {
            let members = ctx.object(value, at)?;
            let idx = ctx.field(members, "idx", at, Self::natural);
            let uri = ctx.field(members, "uri", at, Self::https_uri);
            Some(StatusList {
                idx: idx?,
                uri: uri?,
            })
        })
    }

    pub(super) fn nullifier(&mut self, value: &Value, at: &At<'_>) -> Option<Nullifier> {
        let members = self.object(value, at)?;
        let domain = self.field(members, "domain", at, |ctx, value, at| {
            ctx.matching(
                value,
                at,
                scalar::is_scheme,
                "must be a lowercase name from the nullifier registry",
            )
        });
        let value_hash = self.field(members, "value", at, Self::digest);
        let set_id = self.field(members, "set_id", at, Self::text);
        let set_version = self.field(members, "set_version", at, Self::natural);
        let set_root = self.field(members, "set_root", at, Self::digest);
        let proof_kind = self.field(members, "proof_kind", at, |ctx, value, at| {
            ctx.choice(value, at, ProofKind::from_text)
        });
        Some(Nullifier {
            domain: domain?,
            value: value_hash?,
            set_id: set_id?,
            set_version: set_version?,
            set_root: set_root?,
            proof_kind: proof_kind?,
        })
    }

    pub(super) fn mandate(&mut self, value: &Value, at: &At<'_>) -> Option<Mandate> {
        let members = self.object(value, at)?;
        let mandate_hash = self.field(members, "mandate_hash", at, Self::digest);
        let jti = self.field(members, "jti", at, Self::uuid);
        let root_hash = self.field(members, "root_hash", at, Self::digest);
        let chain = self.optional(members, "chain", at, |ctx, value, at| {
            ctx.digests(value, at, 0)
        });
        let kb_jwt_hash = self.field(members, "kb_jwt_hash", at, Self::digest);
        let nonce = self.field(members, "nonce", at, Self::text);
        let use_index = self.field(members, "use_index", at, Self::natural);
        let consume_leaf = self.optional(members, "consume_leaf", at, Self::consume_leaf);
        let facts_checked = self.optional(members, "facts_checked", at, |ctx, value, at| {
            ctx.list(value, at, 0, Self::fact_checked)
        });
        let status_evidence = self.optional(members, "status_evidence", at, |ctx, value, at| {
            ctx.list(value, at, 0, Self::status_evidence)
        });
        if let (Some(mandate_hash), Some(root_hash), Some(chain)) =
            (mandate_hash, root_hash, &chain)
        {
            let expected = chain
                .as_ref()
                .and_then(|chain| chain.first())
                .unwrap_or(&mandate_hash);
            if root_hash != *expected {
                self.schema(
                    &at.key("root_hash"),
                    "must be the first ancestor, or the mandate itself at depth 0",
                );
            }
        }
        if let (Some(index), Some(leaf)) = (use_index, &consume_leaf) {
            match (index, leaf.is_some()) {
                (0, true) => self.schema(
                    &at.key("consume_leaf"),
                    "must be absent when use_index is 0",
                ),
                (1.., false) => self.schema(
                    &at.key("consume_leaf"),
                    "required when the mandate was used",
                ),
                _ => {}
            }
        }
        if let (Some(index), Some(evidence)) = (use_index, &status_evidence) {
            if index > 0 && evidence.as_ref().is_none_or(Vec::is_empty) {
                self.schema(
                    &at.key("status_evidence"),
                    "required when the mandate was used",
                );
            }
        }
        Some(Mandate {
            mandate_hash: mandate_hash?,
            jti: jti?,
            root_hash: root_hash?,
            chain: chain?.unwrap_or_default(),
            kb_jwt_hash: kb_jwt_hash?,
            nonce: nonce?,
            use_index: use_index?,
            consume_leaf: consume_leaf?,
            facts_checked: facts_checked?.unwrap_or_default(),
            status_evidence: status_evidence?.unwrap_or_default(),
        })
    }

    fn consume_leaf(&mut self, value: &Value, at: &At<'_>) -> Option<ConsumeLeaf> {
        let members = self.object(value, at)?;
        let log_id = self.field(members, "log_id", at, Self::text);
        let leaf_hash = self.field(members, "leaf_hash", at, Self::digest);
        Some(ConsumeLeaf {
            log_id: log_id?,
            leaf_hash: leaf_hash?,
        })
    }

    fn fact_checked(&mut self, value: &Value, at: &At<'_>) -> Option<FactChecked> {
        let members = self.object(value, at)?;
        let policy_hash = self.field(members, "policy_hash", at, Self::digest);
        let outcome = self.field(members, "outcome", at, |ctx, value, at| {
            ctx.constant(value, at, "MET")
        });
        outcome?;
        Some(FactChecked {
            policy_hash: policy_hash?,
        })
    }

    fn status_evidence(&mut self, value: &Value, at: &At<'_>) -> Option<StatusEvidence> {
        let members = self.object(value, at)?;
        let mandate_hash = self.field(members, "mandate_hash", at, Self::digest);
        let list_uri = self.field(members, "list_uri", at, Self::https_uri);
        let idx = self.field(members, "idx", at, Self::natural);
        let token_iat = self.field(members, "token_iat", at, Self::natural);
        let fetched_at = self.field(members, "fetched_at", at, Self::natural);
        let state = self.field(members, "state", at, |ctx, value, at| {
            ctx.constant(value, at, "VALID")
        });
        let via = self.field(members, "via", at, |ctx, value, at| {
            ctx.choice(value, at, StatusVia::from_text)
        });
        state?;
        Some(StatusEvidence {
            mandate_hash: mandate_hash?,
            list_uri: list_uri?,
            idx: idx?,
            token_iat: token_iat?,
            fetched_at: fetched_at?,
            via: via?,
        })
    }

    pub(super) fn authorization(&mut self, value: &Value, at: &At<'_>) -> Option<Authorization> {
        let members = self.object(value, at)?;
        let ad_index = self.field(members, "ad_index", at, Self::natural);
        let action = self.field(members, "action", at, Self::text);
        let amount = self.field(members, "amount", at, Self::natural);
        let currency = self.field(members, "currency", at, |ctx, value, at| {
            ctx.matching(
                value,
                at,
                scalar::is_currency,
                "must be three uppercase letters",
            )
        });
        let counterparty_id_hash = self.field(members, "counterparty_id_hash", at, Self::digest);
        let location = self.field(members, "location", at, Self::uri);
        let cart_hash = self.optional(members, "cart_hash", at, Self::digest);
        let cumulative_after = self.field(members, "cumulative_after", at, Self::natural);
        let count_after = self.field(members, "count_after", at, Self::natural);
        Some(Authorization {
            ad_index: ad_index?,
            action: action?,
            amount: amount?,
            currency: currency?,
            counterparty_id_hash: counterparty_id_hash?,
            location: location?,
            cart_hash: cart_hash?,
            cumulative_after: cumulative_after?,
            count_after: count_after?,
        })
    }

    pub(super) fn payee_check(&mut self, value: &Value, at: &At<'_>) -> Option<PayeeCheck> {
        let members = self.object(value, at)?;
        let scheme = self.field(members, "scheme", at, |ctx, value, at| {
            ctx.matching(
                value,
                at,
                scalar::is_scheme,
                "must be a lowercase scheme name",
            )
        });
        let result = self.field(members, "result", at, |ctx, value, at| {
            ctx.choice(value, at, PayeeResult::from_text)
        });
        let checked_by = self.field(members, "checked_by", at, Self::text);
        let checked_at = self.field(members, "checked_at", at, Self::natural);
        if let (Some(scheme), Some(result)) = (&scheme, result) {
            if scheme == "none" && result != PayeeResult::NotAvailable {
                self.schema(
                    &at.key("result"),
                    "must be not_available when the scheme is none",
                );
            }
        }
        Some(PayeeCheck {
            scheme: scheme?,
            result: result?,
            checked_by: checked_by?,
            checked_at: checked_at?,
        })
    }

    pub(super) fn sca(&mut self, value: &Value, at: &At<'_>) -> Option<Sca> {
        let members = self.object(value, at)?;
        let performed_by = self.field(members, "performed_by", at, Self::text);
        let method = self.field(members, "method", at, Self::text);
        let ts = self.field(members, "ts", at, Self::natural);
        let dynamic_linking_hash = self.optional(members, "dynamic_linking_hash", at, Self::digest);
        Some(Sca {
            performed_by: performed_by?,
            method: method?,
            ts: ts?,
            dynamic_linking_hash: dynamic_linking_hash?,
        })
    }

    pub(super) fn executor(&mut self, value: &Value, at: &At<'_>) -> Option<Executor> {
        let members = self.object(value, at)?;
        let id = self.field(members, "id", at, Self::uri);
        let kid = self.optional(members, "kid", at, Self::kid);
        let cosign_required = self.field(members, "cosign_required", at, Self::boolean);
        if cosign_required == Some(false) {
            self.schema(&at.key("cosign_required"), "must be true");
        }
        Some(Executor {
            id: id?,
            kid: kid?,
            cosign_required: cosign_required?,
        })
    }

    pub(super) fn terms(&mut self, value: &Value, at: &At<'_>) -> Option<Terms> {
        let members = self.object(value, at)?;
        let rulebook_id = self.field(members, "rulebook_id", at, Self::text);
        let version = self.field(members, "version", at, Self::text);
        let hash = self.field(members, "hash", at, Self::digest);
        Some(Terms {
            rulebook_id: rulebook_id?,
            version: version?,
            hash: hash?,
        })
    }

    fn constant(&mut self, value: &Value, at: &At<'_>, expected: &'static str) -> Option<()> {
        let text = self.string(value, at)?;
        if text == expected {
            Some(())
        } else {
            self.schema(at, "has a value this claim cannot carry");
            None
        }
    }
}
