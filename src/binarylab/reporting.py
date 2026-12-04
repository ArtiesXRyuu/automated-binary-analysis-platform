"""Bounded projections and exports of committed Part 12 evidence."""

import json
from dataclasses import dataclass
from functools import lru_cache
from unicodedata import category

from jinja2 import Environment, PackageLoader, StrictUndefined
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from . import _job_evidence as evidence
from ._job_types import Code, JobError, canonical_run
from ._resources import data_file
from .job_store import JobStore

_PAGE_MAX = 100
_OFFSET_MAX = 10_000
_HTML_MAX = 2 * 1024 * 1024
_FIELDS = ("run_id", "fixture_id", "binary_id", "config_hash", "status", "created_utc", "claimed_utc",
           "completed_utc", "result_hash", "reason_code", "retry_of", "size_bytes", "format")
_STYLE = ("body{margin:0;background:#edf0ed;color:#202820;font:16px system-ui,sans-serif;line-height:1.5}"
          "main{max-width:88rem;margin:auto;padding:clamp(1rem,4vw,4rem)}"
          "header{border-bottom:4px solid #38574a;padding-bottom:1.5rem}h1{font-size:clamp(2rem,6vw,4rem);margin:0}"
          "h2,h3{line-height:1.2}section{margin:2rem 0}dl{display:grid;grid-template-columns:max-content 1fr;gap:0.4rem 1rem}"
          "dd{margin:0;overflow-wrap:anywhere}.status{background:#dce9df;color:#163e2b;padding:0.25rem 0.65rem}"
          ".table{overflow:auto}table{border-collapse:collapse;width:100%;background:#f8faf7}"
          "th,td{border-bottom:1px solid #cdd6cd;text-align:left;padding:0.45rem 0.7rem;overflow-wrap:anywhere}"
          "th{background:#dbe4db}code{overflow-wrap:anywhere}caption{text-align:left;padding-bottom:0.4rem}")
STYLE_HASH = evidence.digest(_STYLE.encode("ascii"))


def _style_source() -> str:
    import base64

    return "'sha256-" + base64.b64encode(bytes.fromhex(STYLE_HASH)).decode("ascii") + "'"


SERVED_CSP = ("default-src 'self'; script-src 'none'; object-src 'none'; frame-ancestors 'none'; "
              "base-uri 'none'; form-action 'none'; connect-src 'none'; img-src 'none'; style-src " + _style_source())
OFFLINE_CSP = ("default-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; style-src "
               + _style_source())


class ReportError(ValueError):
    """Sanitized public error with a stable reason."""


def public_run(row: dict) -> dict:
    if "submission_id" in row:
        return {key: row[key] for key in ("submission_id", "status", "created_utc", "reason_code")}
    return {key: row[key] for key in _FIELDS}


def list_runs(store: JobStore, limit: int = 25, offset: int = 0) -> dict:
    if type(limit) is not int or type(offset) is not int or not 1 <= limit <= _PAGE_MAX or not 0 <= offset <= _OFFSET_MAX:
        raise ReportError("INVALID_PAGE")
    fields = ",".join(_FIELDS)
    with store.connection() as conn:
        rows = conn.execute(
            f"""SELECT {fields}, NULL AS submission_id FROM runs JOIN binaries USING(binary_id)
                UNION ALL
                SELECT NULL,NULL,NULL,NULL,status,created_utc,NULL,NULL,NULL,reason_code,NULL,NULL,NULL,submission_id
                FROM submissions_rejected ORDER BY created_utc DESC, run_id DESC, submission_id DESC
                LIMIT ? OFFSET ?""", (limit + 1, offset)).fetchall()
    next_offset = offset + limit
    return {"runs": [public_run({k: v for k, v in dict(row).items() if k != "submission_id" or v is not None})
                     for row in rows[:limit]],
            "next_offset": next_offset if len(rows) > limit and next_offset <= _OFFSET_MAX else None}


@dataclass(frozen=True)
class Published:
    run: dict
    manifest: dict
    analysis: dict
    features: dict
    budget: int


def lookup(store: JobStore, run_id: str) -> dict:
    canonical_run(run_id)
    row = store.lookup(run_id)
    if row is None:
        raise ReportError("RUN_NOT_FOUND")
    return row


def published(store: JobStore, run_id: str) -> Published:
    row = lookup(store, run_id)
    state = row["status"]
    if state not in {"SUCCESS", "PARTIAL"}:
        reasons = {"FAILED": Code.RESULT_FAILED, "TIMEOUT": Code.RESULT_TIMEOUT, "REJECTED": Code.RESULT_REJECTED}
        raise JobError(reasons.get(state, Code.RESULT_UNAVAILABLE))
    bundle = store.read_result(run_id)
    return Published(
        public_run(row), json.loads(bundle[evidence.MANIFEST]), json.loads(bundle[evidence.ANALYSIS]),
        json.loads(bundle[evidence.FEATURES]), evidence.result_budget(row),
    )


@lru_cache(maxsize=1)
def _export_validator():
    names = ("analysis-v1.json", "function-features-v1.json", "report-export-v1.json")
    schemas = {name: json.loads(data_file("schemas", name).read_bytes()) for name in names}
    for schema in schemas.values():
        Draft202012Validator.check_schema(schema)
    registry = Registry().with_resources(
        (f"https://binarylab.local/schemas/{name}", Resource.from_contents(schemas[name])) for name in names[:2]
    )
    return Draft202012Validator(schemas[names[-1]], registry=registry)


def json_export(result: Published) -> bytes:
    document = {"version": "1.0.0", "run": result.run, "manifest": result.manifest,
                "analysis": result.analysis, "function_features": result.features}
    if not _export_validator().is_valid(document):
        raise JobError(Code.RESULT_CORRUPT)
    raw = evidence.json_bytes(document) + b"\n"
    if len(raw) > result.budget:
        raise JobError(Code.EXPORT_LIMIT)
    return raw


def _display(value):
    if value is None:
        return "null"
    if isinstance(value, dict) and {"value", "space"} <= value.keys():
        return _display(value["value"]) + " [" + _display(value["space"]) + "]"
    if isinstance(value, dict) and {"start", "size_bytes"} <= value.keys():
        return f"{_display(value['start'])} ({value['size_bytes']} bytes)"
    raw = value if isinstance(value, str) else json.dumps(value, ensure_ascii=True, sort_keys=True)
    preview = raw[:240]
    visible = "".join(f"\\u{ord(c):04x}" if category(c).startswith("C") else c for c in preview)
    return visible + ("…" if len(raw) > 240 else "")


def _table(title, columns, records, maximum=25):
    return {"title": title, "headers": [label for label, _ in columns],
            "rows": [[_display(row.get(key)) for _, key in columns] for row in records[:maximum]],
            "total": len(records)}


def _graphs(analysis):
    remaining = 200
    graphs = []
    for item in analysis.get("cfgs") or []:
        blocks = item["blocks"][:remaining]
        if not blocks:
            continue
        remaining -= len(blocks)
        visible = {block["id"] for block in blocks}
        edges = [(_display(edge["source_block_id"]), _display(edge["target_block_id"]), _display(edge["kind"]))
                 for edge in item["edges"] if edge["source_block_id"] in visible
                 and edge["target_block_id"] in visible][:50]
        graphs.append({"name": _display(item.get("function_id")), "status": _display(item.get("status")),
                       "nodes": [(_display(b["id"]), _display(b["span"])) for b in blocks], "edges": edges})
        if not remaining:
            break
    calls = analysis.get("calls") or []
    call_nodes = (analysis.get("extensions", {}).get("binarylab.call_graph") or {}).get("nodes") or []
    return graphs, _table("Call graph nodes", [("Identity", "id"), ("Name", "name")], call_nodes, remaining), calls


@lru_cache(maxsize=1)
def _template():
    loader = PackageLoader(__package__, package_path="")
    return Environment(loader=loader, autoescape=True, undefined=StrictUndefined).get_template("report.html")


def html_export(result: Published) -> bytes:
    a = result.analysis
    disassembly = a.get("extensions", {}).get("binarylab.disassembly") or {}
    ranges = disassembly.get("ranges") or []
    assembly = [(r.get("instructions") or []) for r in ranges[:25]]
    instructions = [instruction for group in assembly for instruction in group[:25]]
    graphs, nodes, calls = _graphs(a)
    tables = [
        _table("Engine provenance", [("Engine", "name"), ("Version", "version")], a.get("engines") or []),
        _table("Sections", [("Name", "name"), ("File span", "file_span"), ("Virtual span", "virtual_span")],
               a.get("sections") or []),
        _table("Segments", [("Kind", "kind"), ("File span", "file_span"), ("Virtual span", "virtual_span")],
               a.get("segments") or []),
        _table("Dependencies", [("Kind", "kind"), ("Library", "library"), ("Symbol", "symbol")],
               a.get("dependencies") or []),
        _table("Static features", [("Name", "name"), ("Subject", "subject_id"), ("Status", "status"),
                                   ("Value", "value")], a.get("features") or []),
        _table("Selected assembly", [("Address", "address"), ("Mnemonic", "mnemonic"), ("Operands", "operands")],
               instructions),
        _table("Function discovery", [("Name", "name"), ("Entry", "entry"), ("Status", "status")],
               a.get("functions") or []),
        nodes,
        _table("Call graph edges and unresolved sites", [("Caller", "caller_id"), ("Callee", "callee_id"),
                                                       ("Site", "site"), ("Kind", "kind")], calls),
        _table("Function-feature measurements", [("Function", "name"), ("Entry", "entry"), ("Status", "status"),
                                               ("Instruction evidence", "instructions"), ("CFG", "cfg"),
                                               ("Calls", "calls")], result.features["payload"]["functions"]),
        _table("Analysis limitations", [("Code", "code"), ("Stage", "stage"), ("Scope", "scope")],
               a.get("limitations") or []),
    ]
    raw = _template().render(run=result.run, architecture=a["architecture"], address_spaces=a.get("address_spaces") or [],
                             style=_STYLE,
                             policy=OFFLINE_CSP, graphs=graphs, tables=tables,
                             payload_sha256=result.features["payload_sha256"]).encode("utf-8")
    if len(raw) > min(_HTML_MAX, result.budget):
        raise JobError(Code.EXPORT_LIMIT)
    return raw
