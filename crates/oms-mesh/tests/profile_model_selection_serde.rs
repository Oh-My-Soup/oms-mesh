//! Serde JSON round-trip, wire-format, and bounded fail-closed streaming deserialization
//! regression tests for [`ModelSelectionOverride`] and [`EffectiveModel`] (`CS-34`, `CS-37`).
#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use oms_contracts::{MAX_MODEL_ROLE_SLUG_LEN, ModelRole};
use oms_mesh::profiles::{
    AgentProfileName, EffectiveModel, MAX_MODEL_OVERRIDE_BYTES, ModelOverride,
    ModelSelectionOverride,
};
use serde::{
    Deserialize,
    de::{self, Deserializer, MapAccess, Visitor},
};

#[test]
fn model_selection_override_and_effective_model_round_trip_json_and_reject_invalid_fields() {
    let custom_role = ModelRole::parse("custom-role_1").unwrap();
    let concrete_model = ModelOverride::parse("openai/gpt-5.4-mini").unwrap();
    let alt_model = ModelOverride::parse("anthropic/claude-sonnet-4-6").unwrap();

    // Round-trip all variants of ModelSelectionOverride (exact wire JSON + key-order independence).
    let selection_cases = [
        (
            ModelSelectionOverride::Role(ModelRole::Plan),
            r#"{"kind":"role","value":"plan"}"#,
            r#"{"value":"plan","kind":"role"}"#,
        ),
        (
            ModelSelectionOverride::Role(custom_role.clone()),
            r#"{"kind":"role","value":"custom-role_1"}"#,
            r#"{"value":"custom-role_1","kind":"role"}"#,
        ),
        (
            ModelSelectionOverride::Model(concrete_model.clone()),
            r#"{"kind":"model","value":"openai/gpt-5.4-mini"}"#,
            r#"{"value":"openai/gpt-5.4-mini","kind":"model"}"#,
        ),
    ];
    for (variant, expected_json, reordered_json) in selection_cases {
        let encoded = serde_json::to_string(&variant).unwrap();
        assert_eq!(encoded, expected_json);
        let decoded: ModelSelectionOverride = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, variant);
        let decoded_reordered: ModelSelectionOverride =
            serde_json::from_str(reordered_json).unwrap();
        assert_eq!(decoded_reordered, variant);
        let as_value = serde_json::to_value(&variant).unwrap();
        let decoded_value: ModelSelectionOverride = serde_json::from_value(as_value).unwrap();
        assert_eq!(decoded_value, variant);
    }

    // Round-trip a map of operator overrides as used in configuration payloads.
    let mut override_map = BTreeMap::new();
    override_map.insert(
        AgentProfileName::parse("scout").unwrap(),
        ModelSelectionOverride::Role(ModelRole::Smol),
    );
    override_map.insert(
        AgentProfileName::parse("reviewer").unwrap(),
        ModelSelectionOverride::Model(concrete_model),
    );
    let encoded_map = serde_json::to_string(&override_map).unwrap();
    let decoded_map: BTreeMap<AgentProfileName, ModelSelectionOverride> =
        serde_json::from_str(&encoded_map).unwrap();
    assert_eq!(decoded_map, override_map);

    // Round-trip all variants of EffectiveModel (exact wire JSON + key-order independence).
    let effective_cases = [
        (
            EffectiveModel::Override(alt_model),
            r#"{"kind":"override","value":"anthropic/claude-sonnet-4-6"}"#,
            Some(r#"{"value":"anthropic/claude-sonnet-4-6","kind":"override"}"#),
        ),
        (
            EffectiveModel::Role(ModelRole::Smol),
            r#"{"kind":"role","value":"smol"}"#,
            Some(r#"{"value":"smol","kind":"role"}"#),
        ),
        (
            EffectiveModel::Role(custom_role),
            r#"{"kind":"role","value":"custom-role_1"}"#,
            Some(r#"{"value":"custom-role_1","kind":"role"}"#),
        ),
        (
            EffectiveModel::InheritDefault,
            r#"{"kind":"inherit_default"}"#,
            None,
        ),
    ];
    for (variant, expected_json, reordered_json) in effective_cases {
        let encoded = serde_json::to_string(&variant).unwrap();
        assert_eq!(encoded, expected_json);
        let decoded: EffectiveModel = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, variant);
        if let Some(reordered) = reordered_json {
            let decoded_reordered: EffectiveModel = serde_json::from_str(reordered).unwrap();
            assert_eq!(decoded_reordered, variant);
        }
        let as_value = serde_json::to_value(&variant).unwrap();
        let decoded_value: EffectiveModel = serde_json::from_value(as_value).unwrap();
        assert_eq!(decoded_value, variant);
    }

    // Exact maximum lengths succeed in both key orders.
    let max_role = "r".repeat(MAX_MODEL_ROLE_SLUG_LEN);
    let max_override = "m".repeat(MAX_MODEL_OVERRIDE_BYTES);
    for raw in [
        format!(r#"{{"kind":"role","value":"{max_role}"}}"#),
        format!(r#"{{"value":"{max_role}","kind":"role"}}"#),
    ] {
        assert_eq!(
            serde_json::from_str::<ModelSelectionOverride>(&raw).unwrap(),
            ModelSelectionOverride::Role(ModelRole::parse(&max_role).unwrap())
        );
        assert_eq!(
            serde_json::from_str::<EffectiveModel>(&raw).unwrap(),
            EffectiveModel::Role(ModelRole::parse(&max_role).unwrap())
        );
    }
    for raw in [
        format!(r#"{{"kind":"model","value":"{max_override}"}}"#),
        format!(r#"{{"value":"{max_override}","kind":"model"}}"#),
    ] {
        assert_eq!(
            serde_json::from_str::<ModelSelectionOverride>(&raw).unwrap(),
            ModelSelectionOverride::Model(ModelOverride::parse(&max_override).unwrap())
        );
    }
    for raw in [
        format!(r#"{{"kind":"override","value":"{max_override}"}}"#),
        format!(r#"{{"value":"{max_override}","kind":"override"}}"#),
    ] {
        assert_eq!(
            serde_json::from_str::<EffectiveModel>(&raw).unwrap(),
            EffectiveModel::Override(ModelOverride::parse(&max_override).unwrap())
        );
    }

    // Oversized payloads fail closed in both key orders.
    let oversized_role = "r".repeat(MAX_MODEL_ROLE_SLUG_LEN + 1);
    let oversized_override = "m".repeat(MAX_MODEL_OVERRIDE_BYTES + 1);
    for bad in [
        format!(r#"{{"kind":"role","value":"{oversized_role}"}}"#),
        format!(r#"{{"value":"{oversized_role}","kind":"role"}}"#),
        format!(r#"{{"kind":"model","value":"{oversized_override}"}}"#),
        format!(r#"{{"value":"{oversized_override}","kind":"model"}}"#),
    ] {
        assert!(
            serde_json::from_str::<ModelSelectionOverride>(&bad).is_err(),
            "ModelSelectionOverride must reject oversized payload `{bad}`"
        );
    }
    for bad in [
        format!(r#"{{"kind":"role","value":"{oversized_role}"}}"#),
        format!(r#"{{"value":"{oversized_role}","kind":"role"}}"#),
        format!(r#"{{"kind":"override","value":"{oversized_override}"}}"#),
        format!(r#"{{"value":"{oversized_override}","kind":"override"}}"#),
    ] {
        assert!(
            serde_json::from_str::<EffectiveModel>(&bad).is_err(),
            "EffectiveModel must reject oversized payload `{bad}`"
        );
    }

    // Fail-closed rejection of unknown, duplicate, missing, mismatched, and invalid fields for
    // ModelSelectionOverride.
    for bad in [
        "{}",
        r#""plan""#,
        "null",
        "[]",
        r#"{"kind":"role"}"#,
        r#"{"kind":"model"}"#,
        r#"{"value":"plan"}"#,
        r#"{"kind":"override","value":"openai/gpt-5.4-mini"}"#,
        r#"{"kind":"inherit_default"}"#,
        r#"{"kind":"unknown","value":"plan"}"#,
        r#"{"kind":"role","value":"plan","extra":true}"#,
        r#"{"extra":true,"kind":"role","value":"plan"}"#,
        r#"{"kind":"model","value":"openai/gpt-5.4-mini","extra":1}"#,
        r#"{"kind":"role","kind":"model","value":"plan"}"#,
        r#"{"kind":"role","value":"plan","kind":"role"}"#,
        r#"{"kind":"role","value":"plan","value":"smol"}"#,
        r#"{"value":"plan","value":"smol","kind":"role"}"#,
        r#"{"kind":"role","value":"@plan"}"#,
        r#"{"value":"@plan","kind":"role"}"#,
        r#"{"kind":"role","value":"openai/gpt-5.4-mini"}"#,
        r#"{"value":"openai/gpt-5.4-mini","kind":"role"}"#,
        r#"{"kind":"role","value":""}"#,
        r#"{"kind":"model","value":"@plan"}"#,
        r#"{"value":"@plan","kind":"model"}"#,
        r#"{"kind":"model","value":"bad model"}"#,
        r#"{"kind":"model","value":""}"#,
        r#"{"kind":"role","value":42}"#,
        r#"{"value":{"nested":true},"kind":"model"}"#,
    ] {
        assert!(
            serde_json::from_str::<ModelSelectionOverride>(bad).is_err(),
            "ModelSelectionOverride must reject `{bad}`"
        );
    }

    // Fail-closed rejection of unknown, unexpected, duplicate, missing, and invalid fields for
    // EffectiveModel (explicitly covering InheritDefault with extra/value fields).
    for bad in [
        "{}",
        r#""inherit_default""#,
        "null",
        "[]",
        r#"{"kind":"override"}"#,
        r#"{"kind":"role"}"#,
        r#"{"value":"plan"}"#,
        r#"{"kind":"model","value":"openai/gpt-5.4-mini"}"#,
        r#"{"kind":"unknown"}"#,
        r#"{"kind":"inherit_default","extra":true}"#,
        r#"{"extra":true,"kind":"inherit_default"}"#,
        r#"{"kind":"inherit_default","value":"plan"}"#,
        r#"{"value":"plan","kind":"inherit_default"}"#,
        r#"{"kind":"inherit_default","value":null}"#,
        r#"{"value":null,"kind":"inherit_default"}"#,
        r#"{"kind":"inherit_default","value":{}}"#,
        r#"{"kind":"inherit_default","kind":"inherit_default"}"#,
        r#"{"kind":"override","value":"openai/gpt-5.4-mini","extra":1}"#,
        r#"{"extra":1,"kind":"override","value":"openai/gpt-5.4-mini"}"#,
        r#"{"kind":"role","value":"plan","extra":"nope"}"#,
        r#"{"kind":"role","kind":"override","value":"plan"}"#,
        r#"{"kind":"role","value":"plan","kind":"role"}"#,
        r#"{"kind":"override","value":"openai/gpt-5.4-mini","value":"anthropic/claude-sonnet-4-6"}"#,
        r#"{"value":"plan","value":"smol","kind":"role"}"#,
        r#"{"kind":"role","value":"@plan"}"#,
        r#"{"value":"@plan","kind":"role"}"#,
        r#"{"kind":"role","value":"openai/gpt-5.4-mini"}"#,
        r#"{"value":"openai/gpt-5.4-mini","kind":"role"}"#,
        r#"{"kind":"override","value":"@plan"}"#,
        r#"{"value":"@plan","kind":"override"}"#,
        r#"{"kind":"override","value":"has space"}"#,
        r#"{"kind":"override","value":""}"#,
        r#"{"kind":"role","value":true}"#,
        r#"{"value":[],"kind":"override"}"#,
    ] {
        assert!(
            serde_json::from_str::<EffectiveModel>(bad).is_err(),
            "EffectiveModel must reject `{bad}`"
        );
    }
}

#[test]
fn model_selection_streaming_deserializer_rejects_extra_and_duplicate_fields_without_buffering() {
    struct CountingMapDeserializer<'a> {
        entries: &'a [(&'a str, &'a str)],
        value_reads: Arc<AtomicUsize>,
    }

    struct CountingMapAccess<'a> {
        entries: &'a [(&'a str, &'a str)],
        index: usize,
        value_reads: Arc<AtomicUsize>,
    }

    impl<'de> MapAccess<'de> for CountingMapAccess<'_> {
        type Error = de::value::Error;

        fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
        where
            K: de::DeserializeSeed<'de>,
        {
            let Some((key, _)) = self.entries.get(self.index) else {
                return Ok(None);
            };
            seed.deserialize(de::value::StrDeserializer::<Self::Error>::new(key))
                .map(Some)
        }

        fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
        where
            V: de::DeserializeSeed<'de>,
        {
            let (_, value) = self.entries[self.index];
            self.index = self.index.saturating_add(1);
            self.value_reads.fetch_add(1, Ordering::Relaxed);
            seed.deserialize(de::value::StrDeserializer::<Self::Error>::new(value))
        }
    }

    impl<'de> Deserializer<'de> for CountingMapDeserializer<'_> {
        type Error = de::value::Error;

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct enum identifier ignored_any
        }

        fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
        where
            V: Visitor<'de>,
        {
            visitor.visit_map(CountingMapAccess {
                entries: self.entries,
                index: 0,
                value_reads: self.value_reads,
            })
        }
    }

    // EffectiveModel::InheritDefault rejects unknown or `value` fields without reading their value.
    for (entries, expected_reads) in [
        (
            &[("kind", "inherit_default"), ("extra", "never-read")][..],
            1usize,
        ),
        (
            &[("kind", "inherit_default"), ("value", "never-read")][..],
            1usize,
        ),
        (
            &[("extra", "never-read"), ("kind", "inherit_default")][..],
            0usize,
        ),
        (
            &[("kind", "inherit_default"), ("kind", "inherit_default")][..],
            1usize,
        ),
        (
            &[("kind", "role"), ("value", "plan"), ("extra", "never-read")][..],
            2usize,
        ),
        (
            &[("kind", "role"), ("value", "plan"), ("value", "never-read")][..],
            2usize,
        ),
    ] {
        let reads = Arc::new(AtomicUsize::new(0));
        let res = EffectiveModel::deserialize(CountingMapDeserializer {
            entries,
            value_reads: Arc::clone(&reads),
        });
        assert!(res.is_err(), "EffectiveModel must reject {entries:?}");
        assert_eq!(
            reads.load(Ordering::Relaxed),
            expected_reads,
            "EffectiveModel must not read/buffer rejected field value for {entries:?}"
        );
    }

    // ModelSelectionOverride rejects unknown and duplicate fields without reading their value.
    for (entries, expected_reads) in [
        (
            &[("kind", "role"), ("value", "plan"), ("extra", "never-read")][..],
            2usize,
        ),
        (
            &[("extra", "never-read"), ("kind", "role"), ("value", "plan")][..],
            0usize,
        ),
        (
            &[("kind", "role"), ("kind", "model"), ("value", "plan")][..],
            1usize,
        ),
        (
            &[
                ("kind", "model"),
                ("value", "openai/gpt-5.4-mini"),
                ("value", "never-read"),
            ][..],
            2usize,
        ),
    ] {
        let reads = Arc::new(AtomicUsize::new(0));
        let res = ModelSelectionOverride::deserialize(CountingMapDeserializer {
            entries,
            value_reads: Arc::clone(&reads),
        });
        assert!(
            res.is_err(),
            "ModelSelectionOverride must reject {entries:?}"
        );
        assert_eq!(
            reads.load(Ordering::Relaxed),
            expected_reads,
            "ModelSelectionOverride must not read/buffer rejected field value for {entries:?}"
        );
    }
}
