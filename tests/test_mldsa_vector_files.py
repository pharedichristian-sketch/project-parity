from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "vectors" / "upstream"
EXPECTED_SHA256 = {
    "acvp-mldsa-sigver-fips204-prompt.json": "c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb",
    "acvp-mldsa-sigver-fips204-expectedResults.json": "09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013",
    "wycheproof-mldsa-65-verify.json": "1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034",
    "LICENSE-WYCHEPROOF.txt": "58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd",
}


class MlDsaVectorFileTests(unittest.TestCase):
    def test_upstream_files_match_recorded_digests(self) -> None:
        for name, expected in EXPECTED_SHA256.items():
            with self.subTest(file=name):
                actual = hashlib.sha256((VECTORS / name).read_bytes()).hexdigest()
                self.assertEqual(actual, expected)

    def test_acvp_prompt_and_expected_results_align(self) -> None:
        prompt = json.loads((VECTORS / "acvp-mldsa-sigver-fips204-prompt.json").read_text())
        results = json.loads((VECTORS / "acvp-mldsa-sigver-fips204-expectedResults.json").read_text())
        self.assertEqual(prompt["algorithm"], "ML-DSA")
        self.assertEqual(prompt["mode"], "sigVer")
        self.assertEqual([group["tgId"] for group in prompt["testGroups"]], [group["tgId"] for group in results["testGroups"]])
        prompt_count = sum(len(group["tests"]) for group in prompt["testGroups"])
        result_count = sum(len(group["tests"]) for group in results["testGroups"])
        self.assertEqual(prompt_count, 180)
        self.assertEqual(result_count, prompt_count)
        for prompt_group, result_group in zip(prompt["testGroups"], results["testGroups"]):
            self.assertEqual(
                [test["tcId"] for test in prompt_group["tests"]],
                [test["tcId"] for test in result_group["tests"]],
            )

    def test_wycheproof_declared_test_count_is_correct(self) -> None:
        corpus = json.loads((VECTORS / "wycheproof-mldsa-65-verify.json").read_text())
        observed = sum(len(group["tests"]) for group in corpus["testGroups"])
        self.assertEqual(corpus["numberOfTests"], 210)
        self.assertEqual(observed, corpus["numberOfTests"])


if __name__ == "__main__":
    unittest.main()
