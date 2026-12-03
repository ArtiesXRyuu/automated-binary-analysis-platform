import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from src.binarylab.config import (
    ConfigError,
    config_sha256,
    load_config,
    validate_config,
)

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "configs/default.toml"


class ConfigContractTests(unittest.TestCase):
    def setUp(self):
        self.config = load_config(DEFAULT_PATH)

    def test_default_values_match_design(self):
        self.assertEqual(self.config, {
            "limits": {
                "file_bytes": 16777216,
                "sections": 128,
                "functions": 5000,
                "blocks": 20000,
                "edges": 50000,
                "instructions": 100000,
                "report_bytes": 33554432,
                "job_seconds": 300,
                "workers": 1,
            },
            "analysis": {
                "allowed_formats": ["PE64", "ELF64"],
                "allowed_arch": ["x86_64"],
                "network": False,
            },
        })

    def test_rejects_unknown_keys_at_each_level(self):
        for table in ("config", "limits", "analysis"):
            with self.subTest(table=table):
                config = deepcopy(self.config)
                target = config if table == "config" else config[table]
                target["unexpected"] = 1
                with self.assertRaisesRegex(ConfigError, "unknown keys: unexpected"):
                    validate_config(config)

    def test_rejects_missing_keys_and_wrong_table_types(self):
        for table in ("limits", "analysis"):
            with self.subTest(table=table):
                config = deepcopy(self.config)
                config.pop(table)
                with self.assertRaisesRegex(ConfigError, f"missing keys: {table}"):
                    validate_config(config)
                config[table] = []
                with self.assertRaisesRegex(ConfigError, f"{table} must be a table"):
                    validate_config(config)

        for table, key in (("limits", "file_bytes"), ("analysis", "network")):
            with self.subTest(table=table, key=key):
                config = deepcopy(self.config)
                config[table].pop(key)
                with self.assertRaisesRegex(ConfigError, f"missing keys: {key}"):
                    validate_config(config)

    def test_rejects_invalid_limit_types_and_negative_values(self):
        for name in self.config["limits"]:
            for value in (-1, True, 1.0, "1"):
                with self.subTest(name=name, value=value):
                    config = deepcopy(self.config)
                    config["limits"][name] = value
                    with self.assertRaisesRegex(ConfigError, rf"limits\.{name}"):
                        validate_config(config)

    def test_rejects_zero_timeout_and_zero_workers(self):
        for name in ("job_seconds", "workers"):
            with self.subTest(name=name):
                config = deepcopy(self.config)
                config["limits"][name] = 0
                with self.assertRaisesRegex(ConfigError, rf"limits\.{name}"):
                    validate_config(config)

    def test_accepts_zero_resource_budget_and_a_supported_format_subset(self):
        self.config["limits"]["sections"] = 0
        self.config["analysis"]["allowed_formats"] = ["ELF64"]
        validate_config(self.config)

    def test_rejects_invalid_allowlists(self):
        cases = {
            "allowed_formats": ("PE64", [], [1], ["PE32"], ["ELF64", "ELF64"]),
            "allowed_arch": ("x86_64", [], ["arm64"], ["x86_64", "x86_64"]),
        }
        for name, values in cases.items():
            for value in values:
                with self.subTest(name=name, value=value):
                    config = deepcopy(self.config)
                    config["analysis"][name] = value
                    with self.assertRaisesRegex(ConfigError, rf"analysis\.{name}"):
                        validate_config(config)

    def test_rejects_network_enabled_or_non_boolean(self):
        for value in (True, 0, "false", None):
            with self.subTest(value=value):
                self.config["analysis"]["network"] = value
                with self.assertRaisesRegex(ConfigError, "analysis.network must be false"):
                    validate_config(self.config)

    def test_hash_ignores_toml_formatting_and_key_order(self):
        baseline = config_sha256(self.config)
        self.assertRegex(baseline, r"^[a-f0-9]{64}$")
        limits, analysis = DEFAULT_PATH.read_text(encoding="utf-8").strip().split("\n\n")
        header, *rows = limits.splitlines()
        reordered_limits = "\n".join([header, *reversed(rows)])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.toml"
            path.write_text(f"# Same values\n{analysis}\n\n{reordered_limits}\n", encoding="utf-8")
            self.assertEqual(config_sha256(load_config(path)), baseline)

    def test_hash_changes_with_effective_values_and_array_order(self):
        baseline = config_sha256(self.config)
        changed = deepcopy(self.config)
        changed["limits"]["job_seconds"] += 1
        self.assertNotEqual(config_sha256(changed), baseline)
        self.config["analysis"]["allowed_formats"].reverse()
        self.assertNotEqual(config_sha256(self.config), baseline)

    def test_hash_rejects_invalid_effective_config(self):
        self.config["analysis"]["network"] = True
        with self.assertRaises(ConfigError):
            config_sha256(self.config)


if __name__ == "__main__":
    unittest.main()
