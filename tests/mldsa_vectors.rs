use ml_dsa::{KeyInit, MlDsa65, Signature, VerifyingKey};
use serde_json::Value;

const ACVP_PROMPT: &str = include_str!("../vectors/upstream/acvp-mldsa-sigver-fips204-prompt.json");
const ACVP_EXPECTED: &str =
    include_str!("../vectors/upstream/acvp-mldsa-sigver-fips204-expectedResults.json");
const WYCHEPROOF: &str = include_str!("../vectors/upstream/wycheproof-mldsa-65-verify.json");

fn decode_hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0, "hex value must have even length");
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => panic!("invalid hexadecimal digit"),
            };
            digit(pair[0]) * 16 + digit(pair[1])
        })
        .collect()
}

fn field<'a>(value: &'a Value, name: &str) -> &'a str {
    value
        .get(name)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing string field {name}"))
}

fn verify_raw(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    let Ok(verifying_key) = VerifyingKey::<MlDsa65>::new_from_slice(public_key) else {
        return false;
    };
    let Ok(signature) = Signature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    verifying_key.verify_with_context(message, context, &signature)
}

#[test]
fn nist_acvp_mldsa65_pure_external_sigver_vectors() {
    let prompt: Value = serde_json::from_str(ACVP_PROMPT).expect("valid pinned ACVP prompt JSON");
    let expected: Value =
        serde_json::from_str(ACVP_EXPECTED).expect("valid pinned ACVP expected-results JSON");
    let prompt_groups = prompt["testGroups"].as_array().expect("ACVP prompt groups");
    let expected_groups = expected["testGroups"]
        .as_array()
        .expect("ACVP expected groups");
    let mut tested = 0;

    for group in prompt_groups {
        if group["parameterSet"] != "ML-DSA-65"
            || group["signatureInterface"] != "external"
            || group["preHash"] != "pure"
        {
            continue;
        }
        let group_id = group["tgId"].as_u64().expect("ACVP group id");
        let expected_group = expected_groups
            .iter()
            .find(|candidate| candidate["tgId"].as_u64() == Some(group_id))
            .expect("matching ACVP expected-results group");
        let tests = group["tests"].as_array().expect("ACVP group tests");
        let expected_tests = expected_group["tests"]
            .as_array()
            .expect("ACVP expected test results");
        assert_eq!(tests.len(), expected_tests.len());

        for (test, result) in tests.iter().zip(expected_tests) {
            let test_id = test["tcId"].as_u64().expect("ACVP test id");
            assert_eq!(result["tcId"].as_u64(), Some(test_id));
            let actual = verify_raw(
                &decode_hex(field(test, "pk")),
                &decode_hex(field(test, "message")),
                &decode_hex(field(test, "context")),
                &decode_hex(field(test, "signature")),
            );
            let expected = result["testPassed"]
                .as_bool()
                .expect("ACVP expected result");
            assert_eq!(actual, expected, "ACVP group {group_id}, test {test_id}");
            tested += 1;
        }
    }

    assert_eq!(tested, 15, "unexpected supported ACVP vector count");
}

#[test]
fn c2sp_wycheproof_mldsa65_verify_vectors() {
    let corpus: Value = serde_json::from_str(WYCHEPROOF).expect("valid pinned Wycheproof JSON");
    let groups = corpus["testGroups"].as_array().expect("Wycheproof groups");
    let mut tested = 0;

    for (group_index, group) in groups.iter().enumerate() {
        let public_key = decode_hex(field(group, "publicKey"));
        let tests = group["tests"].as_array().expect("Wycheproof test cases");
        for test in tests {
            let test_id = test["tcId"].as_u64().expect("Wycheproof test id");
            let message = decode_hex(field(test, "msg"));
            let context = test
                .get("ctx")
                .and_then(Value::as_str)
                .map(decode_hex)
                .unwrap_or_default();
            let signature = decode_hex(field(test, "sig"));
            let actual = verify_raw(&public_key, &message, &context, &signature);
            let expected = field(test, "result") == "valid";
            assert_eq!(
                actual, expected,
                "Wycheproof group {group_index}, test {test_id}"
            );
            tested += 1;
        }
    }

    assert_eq!(tested, corpus["numberOfTests"].as_u64().unwrap() as usize);
    assert_eq!(tested, 210, "unexpected pinned Wycheproof vector count");
}
