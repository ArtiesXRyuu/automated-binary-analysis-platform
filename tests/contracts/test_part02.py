import json
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from scripts import fixture

ROOT = Path(__file__).resolve().parents[2]
REQUIRE_TOOLS = fixture.require_tools


class ToolchainLockTests(unittest.TestCase):
    def test_tool_records_distinguish_verification_from_observation(self):
        lock = json.loads((ROOT / "tools.lock.json").read_text(encoding="utf-8"))
        self.assertEqual(lock["lock_version"], 1)
        self.assertEqual(lock["status"], "PARTIAL")
        self.assertEqual(lock["python_lock"], "uv.lock")
        rows = lock["tools"]
        self.assertEqual(len(rows), len({tool["name"] for tool in rows}))
        self.assertTrue({"VERIFIED", "OBSERVED", "NOT VERIFIED"} <= {tool["status"] for tool in rows})
        for tool in rows:
            with self.subTest(tool=tool["name"]):
                self.assertTrue(tool["official_url"].startswith("https://"))
                self.assertTrue(tool["license"])
                self.assertTrue(tool["supported_platforms"])
                self.assertTrue(tool["limitations"])
                if tool["status"] == "NOT VERIFIED":
                    self.assertIsNone(tool["installed_version"])
                if tool["local_sha256"]:
                    self.assertRegex(tool["local_sha256"], r"^[0-9a-f]{64}$")
                    self.assertEqual(tool["local_sha256"], tool["publisher_sha256"])
                    self.assertTrue(tool["artifact_url"].startswith("https://"))

    def test_direct_dependency_wheel_evidence_maps_to_resolved_lock(self):
        tools = json.loads((ROOT / "tools.lock.json").read_text(encoding="utf-8"))["tools"]
        packages = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))["package"]
        packages = {package["name"]: package for package in packages}
        verified = [tool for tool in tools if tool["verification_method"]
                    == "uv.lock and PyPI wheel SHA-256"]
        self.assertEqual(len(verified), 12)
        for tool in verified:
            with self.subTest(tool=tool["name"]):
                package = packages[tool["name"].lower()]
                self.assertEqual(package["version"], tool["selected_version"])
                self.assertIn((tool["artifact_url"], "sha256:" + tool["local_sha256"]),
                              {(wheel["url"], wheel["hash"]) for wheel in package["wheels"]})

    @unittest.skipUnless(shutil.which("git") and (ROOT / ".git").exists(), "Git checkout required")
    def test_generated_artifacts_and_archives_are_ignored(self):
        ignored = [
            "workspace/fixtures/elf/score-O0", "workspace/fixtures/pe/score-Od.exe",
            "workspace/fixtures/manifest-part02.json", "workspace/fixtures/elf/part02-build.json",
            "workspace/fixtures/pe/debug/score-Od.pdb", "workspace/native-part02/build.ninja",
            "wheelhouse/example.whl", "tool-distributions/example.zip", "example.tar.gz",
        ]
        kept = ["fixtures/src/score.c", "fixtures/expected/README.md", "uv.lock", "tools.lock.json"]
        result = subprocess.run(
            ["git", "check-ignore", "--no-index", "--stdin"], cwd=ROOT,
            input="\n".join(ignored + kept) + "\n", capture_output=True, text=True, check=True,
        )
        self.assertEqual(result.stdout.splitlines(), ignored)


class FixtureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        # Unit records contain text bytes. Real fixture format checks run separately.
        self.actual_format_check = fixture.check_artifact_format
        format_check = patch.object(fixture, "check_artifact_format")
        tools = patch.object(fixture, "require_tools", return_value={"readelf": "readelf"})
        self.format_check = format_check.start()
        self.addCleanup(format_check.stop)
        tools.start()
        self.addCleanup(tools.stop)
        for relative in (fixture.SOURCE, Path("configs/default.toml"),
                         Path("fixtures/manifest.schema.json")):
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, destination)

    def create_build_record(self):
        path = self.root / fixture.OUTPUT / "elf"
        path.mkdir(parents=True)
        artifacts = {}
        # Shape-only byte records for integrity tests. The builder alone produces actual fixtures.
        for identifier, (name, _) in reversed(list(fixture.VARIANTS["elf"].items())):
            data = name.encode()
            (path / name).write_bytes(data)
            artifacts[identifier] = {"sha256": sha256(data).hexdigest(), "size": len(data)}
        record = {
            "record_version": fixture.RECORD_VERSION, "profile": "elf", "source_sha256": fixture.SOURCE_SHA256,
            "compiler": "contract-test", "compiler_version": "shape-only",
            "target": "x86_64-linux-gnu", "artifacts": artifacts, "debug": {},
            "commands": [{"exit_status": 0}],
        }
        (path / fixture.METADATA).write_text(json.dumps(record), encoding="utf-8")
        return path

    def test_manifest_schema_ordering_and_verify(self):
        self.create_build_record()
        manifest = fixture.make_manifest(self.root)
        ids = [entry["id"] for entry in manifest["fixtures"]]
        self.assertEqual(ids, sorted(ids))
        self.assertTrue(all(row["source"]["sha256"] == fixture.SOURCE_SHA256
                            for row in manifest["fixtures"]))
        fixture.write_manifest(self.root)
        first = (self.root / fixture.MANIFEST).read_bytes()
        fixture.write_manifest(self.root)
        self.assertEqual(first, (self.root / fixture.MANIFEST).read_bytes())
        fixture.verify_manifest(self.root)

    def test_duplicate_ids_rejected(self):
        self.create_build_record()
        manifest = fixture.make_manifest(self.root)
        manifest["fixtures"].append(deepcopy(manifest["fixtures"][0]))
        with self.assertRaisesRegex(fixture.FixtureError, "duplicate fixture ID"):
            fixture.validate_manifest(manifest, self.root)

    def test_missing_authorization_and_provenance_rejected(self):
        self.create_build_record()
        manifest = fixture.make_manifest(self.root)
        for key in ("authorization", "source", "build"):
            with self.subTest(key=key):
                modified = deepcopy(manifest)
                del modified["fixtures"][0][key]
                with self.assertRaisesRegex(fixture.FixtureError, "schema violation"):
                    fixture.validate_manifest(modified, self.root)

    def test_source_digest_must_match_approved_bytes(self):
        self.create_build_record()
        (self.root / fixture.SOURCE).write_bytes(b"changed")
        with self.assertRaisesRegex(fixture.FixtureError, "approved Part 02 source"):
            fixture.make_manifest(self.root)

    def test_invalid_digest_size_or_missing_bytes_rejected(self):
        path = self.create_build_record() / "score-O0"
        for data in (b"score-00", b"wrong size"):
            with self.subTest(data=data):
                path.write_bytes(data)
                with self.assertRaisesRegex(fixture.FixtureError, "hash or size differs"):
                    fixture.make_manifest(self.root)
        path.unlink()
        with self.assertRaisesRegex(fixture.FixtureError, "missing path"):
            fixture.make_manifest(self.root)

    def test_arbitrary_files_without_managed_build_are_not_approved(self):
        output = self.root / fixture.OUTPUT
        output.mkdir(parents=True)
        (output / "external.elf").write_bytes(b"unapproved")
        with self.assertRaisesRegex(fixture.FixtureError, "no approved Part 02 build records"):
            fixture.make_manifest(self.root)

    @unittest.skipUnless(shutil.which("readelf"), "readelf required")
    def test_bytes_with_fabricated_build_record_fail_actual_format_check(self):
        self.create_build_record()
        self.format_check.side_effect = self.actual_format_check
        with self.assertRaisesRegex(fixture.FixtureError, "readelf exited"):
            fixture.make_manifest(self.root)

    def test_unsupported_target_rejected(self):
        path = self.create_build_record() / fixture.METADATA
        record = json.loads(path.read_text(encoding="utf-8"))
        record["target"] = "aarch64-linux-gnu"
        path.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaisesRegex(fixture.FixtureError, "unsupported build target"):
            fixture.make_manifest(self.root)

    def test_manifest_changes_fail_integrity_verification(self):
        self.create_build_record()
        fixture.write_manifest(self.root)
        path = self.root / fixture.MANIFEST
        manifest = json.loads(path.read_text(encoding="utf-8"))
        manifest["fixtures"][0]["build"]["compiler"] = "other"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaisesRegex(fixture.FixtureError, "differs from approved build"):
            fixture.verify_manifest(self.root)

    def test_symlink_output_stops_before_writing_or_cleaning(self):
        destination = self.root / "elsewhere"
        destination.mkdir()
        try:
            (self.root / "workspace").symlink_to(destination, target_is_directory=True)
        except OSError as error:
            self.skipTest(f"symlink unavailable: {error}")
        with (
            patch.object(fixture, "build_tools", return_value={}),
            self.assertRaisesRegex(fixture.FixtureError, "unsafe path component"),
        ):
            fixture.build(self.root, "elf")
        with self.assertRaisesRegex(fixture.FixtureError, "unsafe path component"):
            fixture.clean(self.root)
        self.assertEqual(list(destination.iterdir()), [])

    def test_cleanup_refuses_unknown_or_modified_files_and_keeps_neighbors(self):
        path = self.create_build_record()
        unknown = path / "unrelated.txt"
        unknown.write_text("preserve", encoding="utf-8")
        neighbor = path.parent / "neighbor.txt"
        neighbor.write_text("preserve", encoding="utf-8")
        with self.assertRaisesRegex(fixture.FixtureError, "unrecognized file"):
            fixture.clean(self.root)
        self.assertTrue(unknown.is_file())
        unknown.unlink()
        artifact = path / "score-O0"
        artifact.write_bytes(b"replacement")
        with self.assertRaisesRegex(fixture.FixtureError, "modified fixture"):
            fixture.clean(self.root)
        self.assertEqual(artifact.read_bytes(), b"replacement")
        artifact.write_bytes(b"score-O0")
        fixture.write_manifest(self.root)
        fixture.clean(self.root)
        self.assertFalse(path.exists())
        self.assertFalse((self.root / fixture.MANIFEST).exists())
        self.assertEqual(neighbor.read_text(encoding="utf-8"), "preserve")

    def test_older_build_record_cannot_generate_a_current_manifest(self):
        path = self.create_build_record() / fixture.METADATA
        record = json.loads(path.read_text(encoding="utf-8"))
        record["record_version"] = 1
        path.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaisesRegex(fixture.FixtureError, "invalid elf build provenance"):
            fixture.make_manifest(self.root)

    def test_failed_build_uses_approved_private_source_and_publishes_nothing(self):
        def fail_build(root, source, stage, tools, log):
            self.assertEqual(source.parent, stage.parent)
            self.assertNotEqual(source, root / fixture.SOURCE)
            self.assertEqual(sha256(source.read_bytes()).hexdigest(), fixture.SOURCE_SHA256)
            (stage / "score-O0").write_bytes(b"incomplete")
            raise fixture.FixtureError("compiler exited 1")

        with (
            patch.object(fixture, "build_tools", return_value={}),
            patch.object(fixture, "build_elf", side_effect=fail_build),
            self.assertRaisesRegex(fixture.FixtureError, "compiler exited 1"),
        ):
            fixture.build(self.root, "elf")
        self.assertEqual(list((self.root / fixture.OUTPUT).iterdir()), [])

    def test_missing_compiler_fails_clearly_before_creating_output(self):
        with patch.object(fixture, "ROOT", self.root), \
                patch.object(fixture.platform, "system", return_value="Linux"), \
                patch.object(fixture.platform, "machine", return_value="x86_64"), \
                patch.object(fixture, "require_tools", REQUIRE_TOOLS), \
                patch.object(fixture.shutil, "which", return_value=None), \
                patch("sys.stderr") as stderr:
            self.assertEqual(fixture.main(["build-elf"]), 2)
            self.assertIn("required tool is unavailable: cc",
                          "".join(call.args[0] for call in stderr.write.call_args_list))
        self.assertFalse((self.root / fixture.OUTPUT).exists())
