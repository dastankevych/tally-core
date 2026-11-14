use crate::error::{Result, TallyError};
use crate::types::{Cid, DidKey, OpId, OpKind, Signature, StreamId};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const DID_KEY_PREFIX: &str = "did:key:ed25519:";

/// Ed25519 cryptographic identity with `did:key` representation.
#[derive(Clone)]
pub struct KeyPair {
    signing_key: SigningKey,
    did: DidKey,
}

impl KeyPair {
    /// Generates a new random Ed25519 keypair.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let did = Self::did_from_vk(&signing_key.verifying_key());
        Self { signing_key, did }
    }

    /// Deterministic keypair from a 32-byte seed (for reproducible tests).
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let did = Self::did_from_vk(&signing_key.verifying_key());
        Self { signing_key, did }
    }

    fn did_from_vk(vk: &VerifyingKey) -> DidKey {
        DidKey(format!("{}{}", DID_KEY_PREFIX, hex::encode(vk.to_bytes())))
    }

    pub fn did(&self) -> &DidKey {
        &self.did
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        let sig = self.signing_key.sign(message);
        Signature(sig.to_bytes())
    }

    pub fn verify_with_did(did: &DidKey, message: &[u8], sig: &Signature) -> Result<()> {
        let hex_part = did
            .as_str()
            .strip_prefix(DID_KEY_PREFIX)
            .ok_or(TallyError::InvalidSignature)?;
        let raw = hex::decode(hex_part).map_err(|_| TallyError::InvalidSignature)?;
        let pk_bytes: [u8; 32] = raw.try_into().map_err(|_| TallyError::InvalidSignature)?;
        let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| TallyError::InvalidSignature)?;
        let ed_sig = ed25519_dalek::Signature::from_bytes(&sig.0);
        vk.verify_strict(message, &ed_sig)
            .map_err(|_| TallyError::InvalidSignature)
    }
}

/// Permission actions assignable inside a UCAN capability.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Action {
    Append,
    Delegate,
    Revoke,
    InstallContract,
    Claim,
    All,
}

/// Scoped capability granted for a stream.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Capability {
    pub action: Action,
    /// Optional restriction to specific data operation kinds (`None` = any kind).
    pub allowed_kinds: Option<BTreeSet<String>>,
}

impl Capability {
    pub fn all() -> Self {
        Self {
            action: Action::All,
            allowed_kinds: None,
        }
    }

    pub fn append_any() -> Self {
        Self {
            action: Action::Append,
            allowed_kinds: None,
        }
    }

    pub fn append_kinds(kinds: impl IntoIterator<Item = String>) -> Self {
        Self {
            action: Action::Append,
            allowed_kinds: Some(kinds.into_iter().collect()),
        }
    }

    pub fn delegate() -> Self {
        Self {
            action: Action::Delegate,
            allowed_kinds: None,
        }
    }

    pub fn revoke() -> Self {
        Self {
            action: Action::Revoke,
            allowed_kinds: None,
        }
    }

    /// Returns true if `self` (parent capability) covers/attenuates `child`.
    pub fn allows(&self, child: &Capability) -> bool {
        if self.action == Action::All {
            return match (&self.allowed_kinds, &child.allowed_kinds) {
                (None, _) => true,
                (Some(parent_k), Some(child_k)) => child_k.is_subset(parent_k),
                (Some(_), None) => false,
            };
        }
        if self.action != child.action {
            return false;
        }
        match (&self.allowed_kinds, &child.allowed_kinds) {
            (None, _) => true,
            (Some(parent_k), Some(child_k)) => child_k.is_subset(parent_k),
            (Some(_), None) => false,
        }
    }

    /// Returns true if this capability permits executing `op_kind`.
    pub fn permits_op_kind(&self, op_kind: &OpKind) -> bool {
        match op_kind {
            OpKind::InstallContract => {
                matches!(self.action, Action::All | Action::InstallContract)
            }
            OpKind::Delegate => matches!(self.action, Action::All | Action::Delegate),
            OpKind::Revoke => matches!(self.action, Action::All | Action::Revoke),
            OpKind::Snapshot => matches!(self.action, Action::All),
            OpKind::Data(kind_name) => match self.action {
                Action::All | Action::Append => match &self.allowed_kinds {
                    None => true,
                    Some(kinds) => kinds.contains(kind_name),
                },
                _ => false,
            },
        }
    }
}

/// User-Controlled Authorization Network (UCAN) capability delegation token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UcanToken {
    pub cid: Cid,
    pub issuer: DidKey,
    pub audience: DidKey,
    pub stream: StreamId,
    pub capabilities: Vec<Capability>,
    /// Expiration timestamp in Unix milliseconds (`u64::MAX` for non-expiring in tests).
    pub expires_at_ms: u64,
    /// Parent UCAN token CID in the delegation chain (`None` for root self-issued tokens).
    pub proof: Option<Cid>,
    pub sig: Signature,
}

impl UcanToken {
    fn canonical_bytes(
        issuer: &DidKey,
        audience: &DidKey,
        stream: &StreamId,
        capabilities: &[Capability],
        expires_at_ms: u64,
        proof: &Option<Cid>,
    ) -> Vec<u8> {
        #[derive(Serialize)]
        struct UcanSignRef<'a> {
            issuer: &'a DidKey,
            audience: &'a DidKey,
            stream: &'a StreamId,
            capabilities: &'a [Capability],
            expires_at_ms: u64,
            proof: &'a Option<Cid>,
        }
        let r = UcanSignRef {
            issuer,
            audience,
            stream,
            capabilities,
            expires_at_ms,
            proof,
        };
        bincode::serialize(&r).expect("UCAN serialization cannot fail")
    }

    /// Issues and signs a new UCAN delegation token.
    pub fn issue(
        issuer_key: &KeyPair,
        audience: DidKey,
        stream: StreamId,
        capabilities: Vec<Capability>,
        expires_at_ms: u64,
        proof: Option<Cid>,
    ) -> Self {
        let issuer = issuer_key.did().clone();
        let bytes = Self::canonical_bytes(
            &issuer,
            &audience,
            &stream,
            &capabilities,
            expires_at_ms,
            &proof,
        );
        let cid = OpId(*blake3::hash(&bytes).as_bytes());
        let sig = issuer_key.sign(&bytes);
        Self {
            cid,
            issuer,
            audience,
            stream,
            capabilities,
            expires_at_ms,
            proof,
            sig,
        }
    }

    /// Verifies the UCAN token's own cryptographic signature and content hash (`cid`).
    pub fn verify_self(&self) -> Result<()> {
        let bytes = Self::canonical_bytes(
            &self.issuer,
            &self.audience,
            &self.stream,
            &self.capabilities,
            self.expires_at_ms,
            &self.proof,
        );
        let expected_cid = OpId(*blake3::hash(&bytes).as_bytes());
        if expected_cid != self.cid {
            return Err(TallyError::InvalidHash);
        }
        KeyPair::verify_with_did(&self.issuer, &bytes, &self.sig)
    }
}

/// Offline UCAN chain & revocation validator.
pub fn verify_ucan_chain<F, R>(
    author: &DidKey,
    stream: &StreamId,
    op_kind: &OpKind,
    proof_cid: &Option<Cid>,
    root_owner: Option<&DidKey>,
    now_ms: u64,
    lookup_ucan: F,
    is_revoked: R,
) -> Result<()>
where
    F: Fn(&Cid) -> Result<Option<UcanToken>>,
    R: Fn(&Cid) -> Result<bool>,
{
    let Some(leaf_cid) = proof_cid else {
        // Without a UCAN proof, only the stream root owner (or initial stream creator) is authorized.
        if let Some(root) = root_owner {
            if author != root {
                return Err(TallyError::Unauthorized(format!(
                    "author {} is not stream root {} and provided no UCAN proof",
                    author, root
                )));
            }
        }
        return Ok(());
    };

    // Walk up the chain from leaf to root, guarding against cycles.
    let mut visited = BTreeSet::new();
    let mut chain = Vec::new();
    let mut current_cid = *leaf_cid;

    loop {
        if !visited.insert(current_cid) {
            return Err(TallyError::Unauthorized("cycle in UCAN delegation chain".into()));
        }
        if is_revoked(&current_cid)? {
            return Err(TallyError::RevokedCapability(current_cid.to_string()));
        }
        let token = lookup_ucan(&current_cid)?.ok_or_else(|| {
            TallyError::Unauthorized(format!("missing UCAN token {}", current_cid))
        })?;
        token.verify_self()?;

        if &token.stream != stream {
            return Err(TallyError::Unauthorized(format!(
                "UCAN stream {} does not match target stream {}",
                token.stream, stream
            )));
        }
        if now_ms >= token.expires_at_ms {
            return Err(TallyError::ExpiredCapability);
        }

        let next = token.proof;
        chain.push(token);
        match next {
            Some(parent_cid) => current_cid = parent_cid,
            None => break,
        }
        if chain.len() > 64 {
            return Err(TallyError::Unauthorized("UCAN chain exceeds maximum depth".into()));
        }
    }

    // Verify leaf audience matches operation author and permits `op_kind`.
    let leaf = &chain[0];
    if &leaf.audience != author {
        return Err(TallyError::Unauthorized(format!(
            "leaf UCAN audience {} does not match author {}",
            leaf.audience, author
        )));
    }
    if !leaf.capabilities.iter().any(|c| c.permits_op_kind(op_kind)) {
        return Err(TallyError::Unauthorized(format!(
            "leaf UCAN lacks permission for {:?}",
            op_kind
        )));
    }

    // Verify attenuation & issuer chaining along every hop (`child` -> `parent`).
    for win in chain.windows(2) {
        let child = &win[0];
        let parent = &win[1];

        if child.issuer != parent.audience {
            return Err(TallyError::Unauthorized(format!(
                "broken UCAN chain: child issuer {} != parent audience {}",
                child.issuer, parent.audience
            )));
        }
        // Parent must hold Delegate (or All) capability to issue child tokens.
        let can_delegate = parent
            .capabilities
            .iter()
            .any(|c| matches!(c.action, Action::All | Action::Delegate));
        if !can_delegate {
            return Err(TallyError::Unauthorized(
                "parent UCAN lacks Delegate capability".into(),
            ));
        }
        if child.expires_at_ms > parent.expires_at_ms {
            return Err(TallyError::Unauthorized(
                "child UCAN cannot outlive parent UCAN".into(),
            ));
        }
        for child_cap in &child.capabilities {
            let allowed = parent
                .capabilities
                .iter()
                .any(|p_cap| p_cap.allows(child_cap));
            if !allowed {
                return Err(TallyError::Unauthorized(format!(
                    "privilege widening rejected: {:?} not covered by parent",
                    child_cap
                )));
            }
        }
    }

    // Verify root token issuer matches stream root owner if established.
    let root_token = chain.last().unwrap();
    if let Some(root) = root_owner {
        if &root_token.issuer != root {
            return Err(TallyError::Unauthorized(format!(
                "root UCAN issuer {} is not stream root {}",
                root_token.issuer, root
            )));
        }
    }

    Ok(())
}
