//! Commerce wire format V2: u64 values are canonical decimal strings, including
//! the embedded cap proof's sequence and policy limit. V1 numeric JSON is rejected.
//! V2 hash domains prevent signatures or commitments from crossing versions.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Current commerce wire/signature encoding revision (separate from the STARK AIR).
pub const WIRE_VERSION: u32 = 2;

pub(crate) fn parse_decimal(value: &str) -> Result<u64, &'static str> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("expected a canonical unsigned decimal string");
    }
    value.parse().map_err(|_| "decimal string exceeds u64")
}

pub(crate) mod u64_string {
    use super::*;
    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = String::deserialize(deserializer)?;
        parse_decimal(&value).map_err(serde::de::Error::custom)
    }
}

// The low-level VES public-input encoding is unchanged. Commerce translates its
// two u64 fields at the wire boundary, then verifies the same native AIR inputs.
pub(crate) mod cap_public_inputs {
    use super::*;
    use ves_stark_primitives::CompliancePublicInputs;
    const PATHS: [&str; 2] = ["/sequenceNumber", "/policyParams/cap"];

    pub fn serialize<S: Serializer>(
        value: &CompliancePublicInputs,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut json = serde_json::to_value(value).map_err(serde::ser::Error::custom)?;
        for path in PATHS {
            let field = json
                .pointer_mut(path)
                .ok_or_else(|| serde::ser::Error::custom("missing commerce cap input"))?;
            let number = field
                .as_u64()
                .ok_or_else(|| serde::ser::Error::custom("invalid commerce cap input"))?;
            *field = serde_json::Value::String(number.to_string());
        }
        json.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<CompliancePublicInputs, D::Error> {
        let mut json = serde_json::Value::deserialize(deserializer)?;
        for path in PATHS {
            let field = json
                .pointer_mut(path)
                .ok_or_else(|| serde::de::Error::custom("missing commerce cap input"))?;
            let text = field
                .as_str()
                .ok_or_else(|| serde::de::Error::custom("commerce V2 requires decimal strings"))?;
            *field = serde_json::json!(parse_decimal(text).map_err(serde::de::Error::custom)?);
        }
        serde_json::from_value(json).map_err(serde::de::Error::custom)
    }
}
