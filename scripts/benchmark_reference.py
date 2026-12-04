"""Independent GNU references and fixed function and edge scoring."""

import hashlib
import re
import subprocess

from src.binarylab.adapters._transport import collect_output

_PROBES = {"branch": "benchmark_branch", "loop": "benchmark_loop"}


def tool(*args, cwd):
    with subprocess.Popen(args, cwd=cwd, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True) as child:
        output, _, status = collect_output(child, 1024 * 1024, 10)
    if status:
        raise ValueError("GNU reference command failed")
    return output.decode("ascii")


def _cfg(path, family, cwd):
    text = tool("objdump", "-dw", "--no-show-raw-insn", "--disassemble=" + _PROBES[family], path, cwd=cwd)
    instructions = [(int(addr, 16), mnemonic, operand.strip()) for addr, mnemonic, operand in
                    re.findall(r"^[ \t]*([a-f\d]+):[ \t]+([a-z][a-z\d]*)[ \t]*([^\n]*)", text, re.MULTILINE)]
    if not instructions:
        raise ValueError("missing reference instructions")
    addrs = [i[0] for i in instructions]
    successors = {}
    leaders = {addrs[0]}
    for n, (address, mnemonic, operand) in enumerate(instructions):
        following = addrs[n + 1:n + 2]
        if mnemonic.startswith("j"):
            target = re.match(r"([a-f\d]+)\s", operand)
            if target is None or int(target[1], 16) not in addrs:
                raise ValueError("unresolved reference branch")
            destinations = [int(target[1], 16)] + ([] if mnemonic == "jmp" else following)
            leaders.update(destinations + following)
            successors[address] = destinations
        elif mnemonic.startswith("ret"):
            leaders.update(following)
            successors[address] = []
        elif mnemonic.startswith("call"):
            raise ValueError("reference scope excludes calls")
        else:
            successors[address] = following
    owners = {}
    for address in addrs:
        if address in leaders:
            leader = address
        owners[address] = leader
    return {"entry": addrs[0], "edges": sorted({(owners[a], b) for a in addrs for b in successors[a]
                                               if owners[a] != owners[b] or a >= b})}


def reference(path, family, variant, cwd):
    section = tool("readelf", "-SW", path, cwd=cwd)
    matches = re.findall(r"\]\s+\.text\s+PROGBITS\s+([a-f\d]+)\s+([a-f\d]+)\s+([a-f\d]+)\s+\S+\s+([^\s]+)", section)
    if len(matches) != 1 or "X" not in matches[0][3]:
        raise ValueError("missing unique executable .text")
    start, offset, size = [int(value, 16) for value in matches[0][:3]]
    content = (cwd / path).read_bytes()
    if not size or offset + size > len(content):
        raise ValueError("invalid reference .text extent")
    program = tool("readelf", "-lW", path, cwd=cwd)
    for fields in (line.split() for line in program.splitlines() if line.strip().startswith("LOAD ")):
        load_offset, load_va, _, length = [int(x, 16) for x in fields[1:5]]
        if ("E" in fields[6:-1] and load_va <= start and start + size <= load_va + length
                and offset == load_offset + start - load_va):
            break
    else:
        raise ValueError("no matching executable load segment")
    symbols = tool("nm", "-n", "-S", "--defined-only", path, cwd=cwd)
    entries = {int(a, 16) for a, n in re.findall(r"^([a-f\d]+)\s+([a-f\d]+)\s+[Tt]\s", symbols, re.MULTILINE)
               if start <= int(a, 16) < start + size and int(n, 16) > 0}
    ambiguous = {int(a, 16) for a in re.findall(r"^([a-f\d]+)\s+[Tt]\s", symbols, re.MULTILINE)
                 if start <= int(a, 16) < start + size} - entries
    return {"address_space": "elf_link_va", "text_va": start, "text_offset": offset, "text_size": size,
            "text_sha256": hashlib.sha256(content[offset:offset + size]).hexdigest(),
            "functions": sorted(entries), "ambiguous": sorted(ambiguous),
            "cfg": _cfg(path, family, cwd) if family in _PROBES and variant == "elf-o0" else None}


def score(reference_entries, predictions):
    expected, observed = set(reference_entries), set(predictions)
    tp, fp, fn = len(expected & observed), len(observed - expected), len(expected - observed)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * precision * recall / (precision + recall) if precision is not None and recall is not None and precision + recall else None
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1}


def evaluate(truth, analysis):
    start, size = truth["text_va"], truth["text_size"]
    predictions = set()
    uncertain = outside = 0
    by_id = {}
    for node in analysis.get("functions") or []:
        addr = node.get("entry")
        if not addr or addr["space"] != truth["address_space"]:
            outside += 1
            continue
        va = int(addr["value"], 16)
        by_id[node["id"]] = va
        if not start <= va < start + size:
            outside += 1
        elif node["status"] == "UNKNOWN" or va in truth["ambiguous"]:
            uncertain += 1
        else:
            predictions.add(va)
    result = {"functions": score(truth["functions"], predictions), "outside": outside, "uncertain": uncertain, "cfg": None}
    if truth["cfg"] is not None:
        cfg = next((g for g in analysis.get("cfgs") or [] if by_id.get(g["function_id"]) == truth["cfg"]["entry"]), None)
        observed = set()
        if cfg:
            addresses = {b["id"]: int(b["span"]["start"]["value"], 16) for b in cfg["blocks"]
                         if b["span"]["start"]["space"] == truth["address_space"]}
            observed = {(addresses[e["source_block_id"]], addresses[e["target_block_id"]]) for e in cfg["edges"]
                        if e["source_block_id"] in addresses and e["target_block_id"] in addresses}
        result["cfg"] = {"evidence_status": cfg["status"] if cfg else "UNKNOWN",
                         **score(map(tuple, truth["cfg"]["edges"]), observed)}
    return result
