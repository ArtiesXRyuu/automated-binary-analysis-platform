"""Exercise document shapes in memory without producing analysis evidence."""

import json
from pathlib import Path
import unittest

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ModuleNotFoundError as error:
    if error.name != "jsonschema":
        raise
    Draft202012Validator = FormatChecker = None

ROOT = Path(__file__).resolve().parents[2]
DIGEST = "a" * 64


@unittest.skipUnless(Draft202012Validator, "jsonschema is not available")
class SchemaContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analysis = cls.read_validator("schemas/analysis-v1.json")
        cls.manifest = cls.read_validator("fixtures/manifest.schema.json")

    @staticmethod
    def read_validator(path):
        schema = json.loads((ROOT / path).read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        return Draft202012Validator(schema, format_checker=FormatChecker())

    def setUp(self):
        # These literals exercise field constraints. They describe no real run or fixture.
        self.evidence = {
            "schema_version": "1.0.0",
            "run_id": "01234567-89ab-4def-8123-456789abcdef",
            "binary_id": f"sha256:{DIGEST}",
            "status": "PARTIAL",
            "input": {"fixture_id": "shape-only", "size_bytes": None},
            "engines": [{"name": "shape-test", "version": "contract-only"}],
            "limitations": [{"code": "SHAPE_ONLY", "stage": "test"}],
        }
        self.fixture = {
            "id": "shape-only",
            "path": "workspace/fixtures/shape.elf",
            "expected_sha256": DIGEST,
            "expected_size": 1,
            "format": "ELF64",
            "architecture": "x86_64",
            "platform": "linux",
            "authorization": {"kind": "self_authored", "reference": "shape-only"},
            "source": {"path": "fixtures/src/shape.c", "sha256": DIGEST},
            "build": {
                "compiler": "shape-only",
                "compiler_version": "shape-only",
                "flags": [],
                "expected_source_functions": [],
            },
        }

    def test_analysis_core_required_fields_match_appendix_a(self):
        self.analysis.validate(self.evidence)
        for key in ("schema_version", "run_id", "binary_id", "status", "input", "engines",
                    "limitations"):
            with self.subTest(key=key):
                candidate = {name: value for name, value in self.evidence.items() if name != key}
                self.assertFalse(self.analysis.is_valid(candidate))

    def test_unknown_empty_and_unemitted_collections_have_distinct_valid_shapes(self):
        for fields in ({}, {"functions": None}, {"functions": []}):
            self.analysis.validate(self.evidence | fields)
        self.assertFalse(self.analysis.is_valid(self.evidence | {"functions": {}}))

    def test_rejects_bad_identifiers_hashes_and_unknown_core_properties(self):
        cases = (
            {"run_id": "01234567-89ab-1def-8123-456789abcdef"},
            {"binary_id": DIGEST},
            {"config_sha256": DIGEST.upper()},
            {"config_sha256": DIGEST + "\n"},
            {"unrecognized": True},
            {"input": self.evidence["input"] | {"path": "/unexpected"}},
        )
        for fields in cases:
            with self.subTest(fields=fields):
                self.assertFalse(self.analysis.is_valid(self.evidence | fields))

    def test_extensions_require_a_namespace(self):
        self.analysis.validate(self.evidence | {"extensions": {"example.scope": {}}})
        self.assertFalse(self.analysis.is_valid(self.evidence | {"extensions": {"scope": {}}}))

    def test_function_address_and_provenance(self):
        function = {
            "id": "f1",
            "name": None,
            "entry": {"space": "elf_link_va", "value": "0x1a"},
            "ranges": None,
            "status": "PARTIAL",
            "provenance": {"engine": "shape-test", "stage": "function", "confidence": "inferred"},
        }
        self.analysis.validate(self.evidence | {"functions": [function]})
        for address, space in (("0x01", "elf_link_va"), ("0xA", "elf_link_va"),
                               ("0x1", "runtime_va"), ("0x10000000000000000", "elf_link_va")):
            with self.subTest(address=address, space=space):
                changed = function | {"entry": {"space": space, "value": address}}
                self.assertFalse(self.analysis.is_valid(self.evidence | {"functions": [changed]}))
        del function["provenance"]
        self.assertFalse(self.analysis.is_valid(self.evidence | {"functions": [function]}))

    def test_fixture_manifest_shape_and_required_authorization(self):
        self.manifest.validate({"schema_version": "1.0.0", "fixtures": [self.fixture]})
        del self.fixture["authorization"]
        self.assertFalse(self.manifest.is_valid({"schema_version": "1.0.0",
                                                 "fixtures": [self.fixture]}))

    def test_fixture_manifest_rejects_absolute_and_escaping_paths(self):
        for path in ("/etc/fixture", "../shape.elf", "fixtures/../shape.elf",
                     "C:/fixtures/shape.exe", r"fixtures\shape.exe", "fixtures/shape.elf\n"):
            with self.subTest(path=path):
                manifest = {"schema_version": "1.0.0", "fixtures": [self.fixture | {"path": path}]}
                self.assertFalse(self.manifest.is_valid(manifest))
