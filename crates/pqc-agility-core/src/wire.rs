//! `WIRE:v1` envelopes (Blueprint Section 9.5): the JSON representation of
//! `schemas/wire-envelope-v1.schema.json`, strict parsing, and WebTransport stream framing.
//!
//! Parsing is the receiver's step 1: an unknown version, an unknown field, a missing or malformed
//! field, a `uint64` sent as a JSON number, a non-canonical UUID, or a channel without its required
//! fields is rejected before any key is looked up. The JSON text itself is never signed; the
//! signed input is rebuilt from the decoded fields ([`WireEnvelope::signed_input`]).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};

use crate::Error;
use crate::ids::is_canonical_uuid;
pub use crate::signed_inputs::Channel;
use crate::signed_inputs::{Payload, Wire};

/// Why an envelope was rejected at parsing (internal; callers see the uniform error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Not a JSON object.
    NotJson,
    /// `v` is not `WIRE:v1`.
    UnknownVersion,
    /// A field outside the schema.
    UnknownField(String),
    /// A required field is missing or null.
    Missing(&'static str),
    /// A field has the wrong type or form.
    Invalid(&'static str),
}

/// The routing and replay fields of an envelope (everything except the protected payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireHeader {
    /// Channel.
    pub channel: Channel,
    /// Sending organization.
    pub sender_org_id: String,
    /// Receiving organization.
    pub receiver_org_id: String,
    /// The sender's signature or MAC key label.
    pub signer_key_label: String,
    /// The sender's signature or MAC key version.
    pub signer_key_version: u32,
    /// The key protecting the payload (recipient KEM key in Mode B; shared key in Mode A).
    pub recipient_key_label: String,
    /// Its version.
    pub recipient_key_version: u32,
    /// Idempotency key or webhook identifier (`b2b`, `webhook`).
    pub message_id: Option<String>,
    /// `METHOD /path?query` (`b2b`, `webhook`).
    pub endpoint: Option<String>,
    /// Session (`ws`, `wt`).
    pub session_id: Option<String>,
    /// Stream (`wt`).
    pub stream_id: Option<u64>,
    /// Strictly increasing per session and stream (`ws`, `wt`).
    pub sequence: Option<u64>,
    /// Sender's clock, milliseconds since the Unix epoch.
    pub timestamp_epoch_ms: u64,
}

/// A complete envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireEnvelope {
    /// Routing and replay fields.
    pub header: WireHeader,
    /// KEM ciphertext (Mode B).
    pub kem_ciphertext: Option<Vec<u8>>,
    /// IV or nonce.
    pub iv: Vec<u8>,
    /// Ciphertext.
    pub ciphertext: Vec<u8>,
    /// Signature or MAC over the `WIRE:v1` signed input.
    pub signature: Vec<u8>,
}

const FIELDS: &[&str] = &[
    "v",
    "channel",
    "sender_org_id",
    "receiver_org_id",
    "signer_key_label",
    "signer_key_version",
    "recipient_key_label",
    "recipient_key_version",
    "message_id",
    "endpoint",
    "session_id",
    "stream_id",
    "sequence",
    "timestamp_epoch_ms",
    "kem_ciphertext",
    "iv",
    "ciphertext",
    "signature",
];

fn channel_from(s: &str) -> Option<Channel> {
    Some(match s {
        "b2b" => Channel::B2b,
        "ws" => Channel::Ws,
        "wt" => Channel::Wt,
        "webhook" => Channel::Webhook,
        _ => return None,
    })
}

/// `METHOD /target`: an upper-case method, one space, a target starting with `/` and no whitespace.
fn valid_endpoint(s: &str) -> bool {
    let Some((method, target)) = s.split_once(' ') else {
        return false;
    };
    !method.is_empty()
        && method.bytes().all(|b| b.is_ascii_uppercase())
        && target.starts_with('/')
        && !target.chars().any(char::is_whitespace)
}

/// A `uint64` as a decimal string without leading zeros (schema `uint64`).
fn parse_u64(s: &str) -> Option<u64> {
    let canonical =
        s == "0" || (s.len() <= 20 && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()));
    if canonical { s.parse().ok() } else { None }
}

/// Checks a header against the schema and the channel's required fields.
pub fn validate_header(h: &WireHeader) -> Result<(), EnvelopeError> {
    let label_ok = |l: &str| !l.is_empty() && l.len() <= 200;
    if !is_canonical_uuid(&h.sender_org_id) {
        return Err(EnvelopeError::Invalid("sender_org_id"));
    }
    if !is_canonical_uuid(&h.receiver_org_id) {
        return Err(EnvelopeError::Invalid("receiver_org_id"));
    }
    if !label_ok(&h.signer_key_label) {
        return Err(EnvelopeError::Invalid("signer_key_label"));
    }
    if !label_ok(&h.recipient_key_label) {
        return Err(EnvelopeError::Invalid("recipient_key_label"));
    }
    if let Some(id) = &h.message_id
        && !is_canonical_uuid(id)
    {
        return Err(EnvelopeError::Invalid("message_id"));
    }
    if let Some(e) = &h.endpoint
        && !valid_endpoint(e)
    {
        return Err(EnvelopeError::Invalid("endpoint"));
    }
    if let Some(s) = &h.session_id
        && (s.is_empty() || s.chars().count() > 255)
    {
        return Err(EnvelopeError::Invalid("session_id"));
    }
    match h.channel {
        Channel::B2b | Channel::Webhook => {
            if h.message_id.is_none() {
                return Err(EnvelopeError::Missing("message_id"));
            }
            if h.endpoint.is_none() {
                return Err(EnvelopeError::Missing("endpoint"));
            }
        }
        Channel::Ws | Channel::Wt => {
            if h.session_id.is_none() {
                return Err(EnvelopeError::Missing("session_id"));
            }
            if h.sequence.is_none() {
                return Err(EnvelopeError::Missing("sequence"));
            }
            if h.channel == Channel::Wt && h.stream_id.is_none() {
                return Err(EnvelopeError::Missing("stream_id"));
            }
        }
    }
    Ok(())
}

struct Reader<'a>(&'a Map<String, Value>);

impl Reader<'_> {
    /// `None` for absent or null.
    fn get(&self, k: &str) -> Option<&Value> {
        self.0.get(k).filter(|v| !v.is_null())
    }

    fn string(&self, k: &'static str) -> Result<Option<String>, EnvelopeError> {
        match self.get(k) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(EnvelopeError::Invalid(k)),
        }
    }

    fn required_string(&self, k: &'static str) -> Result<String, EnvelopeError> {
        self.string(k)?.ok_or(EnvelopeError::Missing(k))
    }

    fn u32(&self, k: &'static str) -> Result<u32, EnvelopeError> {
        let v = self.get(k).ok_or(EnvelopeError::Missing(k))?;
        v.as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(EnvelopeError::Invalid(k))
    }

    fn u64(&self, k: &'static str) -> Result<Option<u64>, EnvelopeError> {
        match self.get(k) {
            None => Ok(None),
            Some(Value::String(s)) => parse_u64(s).map(Some).ok_or(EnvelopeError::Invalid(k)),
            // JSON numbers lose precision above 2^53, so uint64 values must be strings.
            Some(_) => Err(EnvelopeError::Invalid(k)),
        }
    }

    fn bytes(&self, k: &'static str) -> Result<Option<Vec<u8>>, EnvelopeError> {
        match self.string(k)? {
            None => Ok(None),
            Some(s) => STANDARD
                .decode(s)
                .map(Some)
                .map_err(|_| EnvelopeError::Invalid(k)),
        }
    }

    fn required_bytes(&self, k: &'static str) -> Result<Vec<u8>, EnvelopeError> {
        self.bytes(k)?.ok_or(EnvelopeError::Missing(k))
    }
}

impl WireEnvelope {
    /// Parses and validates an envelope (receiver step 1).
    pub fn parse(json: &str) -> Result<Self, EnvelopeError> {
        if json.len() > crate::limits::MAX_WIRE_ENVELOPE {
            return Err(EnvelopeError::Invalid("envelope size"));
        }
        // Strict: a field given twice would let another reader of the same text see other values.
        let value: Value = crate::json::from_str_strict(json).map_err(|e| match e {
            crate::json::StrictJsonError::DuplicateKey => {
                EnvelopeError::Invalid("a field appears twice")
            }
            crate::json::StrictJsonError::Syntax => EnvelopeError::NotJson,
        })?;
        let obj = value.as_object().ok_or(EnvelopeError::NotJson)?;
        if let Some(unknown) = obj.keys().find(|k| !FIELDS.contains(&k.as_str())) {
            return Err(EnvelopeError::UnknownField(unknown.clone()));
        }
        let r = Reader(obj);
        if r.string("v")?.as_deref() != Some("WIRE:v1") {
            return Err(EnvelopeError::UnknownVersion);
        }
        let channel = channel_from(&r.required_string("channel")?)
            .ok_or(EnvelopeError::Invalid("channel"))?;
        let header = WireHeader {
            channel,
            sender_org_id: r.required_string("sender_org_id")?,
            receiver_org_id: r.required_string("receiver_org_id")?,
            signer_key_label: r.required_string("signer_key_label")?,
            signer_key_version: r.u32("signer_key_version")?,
            recipient_key_label: r.required_string("recipient_key_label")?,
            recipient_key_version: r.u32("recipient_key_version")?,
            message_id: r.string("message_id")?,
            endpoint: r.string("endpoint")?,
            session_id: r.string("session_id")?,
            stream_id: r.u64("stream_id")?,
            sequence: r.u64("sequence")?,
            timestamp_epoch_ms: r
                .u64("timestamp_epoch_ms")?
                .ok_or(EnvelopeError::Missing("timestamp_epoch_ms"))?,
        };
        validate_header(&header)?;
        Ok(Self {
            header,
            kem_ciphertext: r.bytes("kem_ciphertext")?,
            iv: r.required_bytes("iv")?,
            ciphertext: r.required_bytes("ciphertext")?,
            signature: r.required_bytes("signature")?,
        })
    }

    /// Serializes the envelope; absent optional fields are `null`, `uint64` values are strings.
    pub fn to_json(&self) -> String {
        let h = &self.header;
        let opt_str =
            |s: &Option<String>| s.as_ref().map_or(Value::Null, |v| Value::String(v.clone()));
        let opt_u64 = |n: Option<u64>| n.map_or(Value::Null, |v| Value::String(v.to_string()));
        let mut m = Map::new();
        m.insert("v".into(), Value::String("WIRE:v1".into()));
        m.insert("channel".into(), Value::String(h.channel.as_str().into()));
        m.insert(
            "sender_org_id".into(),
            Value::String(h.sender_org_id.clone()),
        );
        m.insert(
            "receiver_org_id".into(),
            Value::String(h.receiver_org_id.clone()),
        );
        m.insert(
            "signer_key_label".into(),
            Value::String(h.signer_key_label.clone()),
        );
        m.insert(
            "signer_key_version".into(),
            Value::from(h.signer_key_version),
        );
        m.insert(
            "recipient_key_label".into(),
            Value::String(h.recipient_key_label.clone()),
        );
        m.insert(
            "recipient_key_version".into(),
            Value::from(h.recipient_key_version),
        );
        m.insert("message_id".into(), opt_str(&h.message_id));
        m.insert("endpoint".into(), opt_str(&h.endpoint));
        m.insert("session_id".into(), opt_str(&h.session_id));
        m.insert("stream_id".into(), opt_u64(h.stream_id));
        m.insert("sequence".into(), opt_u64(h.sequence));
        m.insert(
            "timestamp_epoch_ms".into(),
            Value::String(h.timestamp_epoch_ms.to_string()),
        );
        m.insert(
            "kem_ciphertext".into(),
            self.kem_ciphertext
                .as_ref()
                .map_or(Value::Null, |b| Value::String(STANDARD.encode(b))),
        );
        m.insert("iv".into(), Value::String(STANDARD.encode(&self.iv)));
        m.insert(
            "ciphertext".into(),
            Value::String(STANDARD.encode(&self.ciphertext)),
        );
        m.insert(
            "signature".into(),
            Value::String(STANDARD.encode(&self.signature)),
        );
        Value::Object(m).to_string()
    }

    /// The `WIRE:v1` signed input rebuilt from the decoded fields.
    pub fn signed_input(&self) -> Result<Vec<u8>, Error> {
        signed_input(
            &self.header,
            self.kem_ciphertext.as_deref(),
            &self.iv,
            &self.ciphertext,
        )
    }
}

/// The `WIRE:v1` signed input for a header and payload.
pub fn signed_input(
    h: &WireHeader,
    kem_ciphertext: Option<&[u8]>,
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    Wire {
        channel: h.channel,
        sender_org_id: &h.sender_org_id,
        receiver_org_id: &h.receiver_org_id,
        signer_key_label: &h.signer_key_label,
        signer_key_version: h.signer_key_version,
        recipient_key_label: &h.recipient_key_label,
        recipient_key_version: h.recipient_key_version,
        message_id: h.message_id.as_deref(),
        endpoint: h.endpoint.as_deref(),
        session_id: h.session_id.as_deref(),
        stream_id: h.stream_id,
        sequence: h.sequence,
        timestamp_epoch_ms: h.timestamp_epoch_ms,
        payload: Payload {
            kem_ciphertext,
            iv,
            ciphertext,
        },
    }
    .signed_input()
}

/// WebTransport stream framing: `uint32_be(length) || envelope JSON`.
pub fn frame(json: &str) -> Option<Vec<u8>> {
    let len = u32::try_from(json.len()).ok()?;
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(json.as_bytes());
    Some(out)
}

/// Reads one framed envelope from the front of `buf`; returns it and the remaining bytes, or
/// `None` if `buf` does not yet hold a complete frame (or the frame is not UTF-8).
pub fn unframe(buf: &[u8]) -> Option<(&str, &[u8])> {
    let (len, rest) = buf.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    let (body, rest) = rest.split_at_checked(len)?;
    Some((std::str::from_utf8(body).ok()?, rest))
}
