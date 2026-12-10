#!/usr/bin/env python3
"""Every public function that takes a fixed ephemeral key exists only with the cargo feature
`test-vectors`: a reused ephemeral key voids the handshake's guarantees (Noise rev 34 sections 5.3 and
14), so no build that ships may reach one. This checks that:

- the source: every `pub fn` under src/ with a parameter of type `Keypair` (or `Option<Keypair>`) named
  `e` or containing `ephemeral` is in EPHEMERAL, and is gated as listed there: a `#[cfg(...)]` naming
  `feature = "test-vectors"` on the function, or a `#[cfg(test)]` module around it (not public API).
  A function found and not listed, a listed one not found, a wrong gate, or 0 found is a failure
- the manifest: `test-vectors` is a feature, it is not in `default`, and no other feature names it
  (`test-vectors`, `dep:...` or `alice-channel/test-vectors` in its list)
- the type system: a crate that depends on this one with its default features, or with every feature
  except `test-vectors` (`async`), and calls any of the gated functions fails with E0599 naming the
  function and its type; the same calls compile when the dependent enables `alice-channel/test-vectors`
  (the control)

A small crate is written under the target directory with a path dependency on this one and this
repository's Cargo.lock. Running fewer checks than listed (0 included) is a failure.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FEATURE = "test-vectors"

GATE_FEATURE = "feature-test-vectors"
GATE_CFG_TEST = "cfg-test-module"

# every public function that takes an ephemeral key: (file under src/, function) -> its gate
EPHEMERAL = {
    ("anonymous.rs", "start_with_ephemeral"): GATE_FEATURE,
    ("anonymous.rs", "with_ephemeral"): GATE_FEATURE,
    ("noise/nk.rs", "initiator_with_ephemeral"): GATE_FEATURE,
    ("noise/nk.rs", "responder_with_ephemeral"): GATE_FEATURE,
    ("noise/nk.rs", "set"): GATE_CFG_TEST,
    ("noise.rs", "initiator_with_ephemeral"): GATE_FEATURE,
    ("noise.rs", "responder_with_ephemeral"): GATE_FEATURE,
    ("datagram.rs", "start_with_ephemeral"): GATE_FEATURE,
    ("datagram.rs", "respond_with_ephemeral"): GATE_FEATURE,
}

# fixture call -> (the function E0599 must name, the type the same line must name); one per GATE_FEATURE
# entry of EPHEMERAL, each called from a crate with the default features and with `async`
CALLS = {
    "anon_initiate": ("start_with_ephemeral", "Initiate"),
    "anon_respond": ("with_ephemeral", "Respond"),
    "nk_initiator": ("initiator_with_ephemeral", "NkHandshakeState"),
    "nk_responder": ("responder_with_ephemeral", "NkHandshakeState"),
    "ik_initiator": ("initiator_with_ephemeral", "HandshakeState"),
    "ik_responder": ("responder_with_ephemeral", "HandshakeState"),
    "dgram_initiator": ("start_with_ephemeral", "Initiator"),
    "dgram_responder": ("respond_with_ephemeral", "Responder"),
}

# fixture feature -> (the alice-channel features it enables, the call; None = the control, every call compiles)
CASES = {
    **{f"{build}_{call}": (enables, call) for build, enables in (("default", []), ("async", ["async"])) for call in CALLS},
    "control": ([FEATURE], None),
}

CARGO_TOML = """[package]
name = "alice-channel-test-vectors-fixture"
version = "0.0.0"
edition = "2021"
publish = false
license = "LicenseRef-Proprietary"

[lib]
path = "lib.rs"

[dependencies]
alice-channel = {{ path = "{root}" }}

[features]
{features}

[workspace]
"""

BODIES = {
    "anon_initiate": "let _ = Initiate::start_with_ephemeral([9; 32], key(1));",
    "anon_respond": "let _ = Respond::with_ephemeral(key(2), key(1));",
    "nk_initiator": "let _ = NkHandshakeState::initiator_with_ephemeral(b\"p\", [9; 32], key(1));",
    "nk_responder": "let _ = NkHandshakeState::responder_with_ephemeral(b\"p\", key(2), key(1));",
    "ik_initiator": "let _ = HandshakeState::initiator_with_ephemeral(b\"p\", key(2), [9; 32], key(1));",
    "ik_responder": "let _ = HandshakeState::responder_with_ephemeral(b\"p\", key(2), key(1));",
    # the arguments' types come from the call: a closure that is never run needs no credential or certificate
    "dgram_initiator": "let _ = |cred, peer, at| Initiator::start_with_ephemeral(cred, policy, peer, at, key(1));",
    "dgram_responder": "let _ = |r: &mut Responder, cred, packet: &[u8]| r.respond_with_ephemeral(cred, policy, packet, key(1));",
}

LIB_HEAD = """#![allow(dead_code, unused_variables, unused_imports)]
use alice_channel::datagram::{Initiator, Responder};
use alice_channel::noise::nk::NkHandshakeState;
use alice_channel::noise::{HandshakeState, Keypair};
use alice_channel::{Initiate, PeerPolicy, Respond};

fn key(fill: u8) -> Keypair {
    Keypair::from_secret([fill; 32])
}
"""


def lib_rs() -> str:
    parts = [LIB_HEAD]
    for call, body in BODIES.items():
        cfg = ", ".join(f'feature = "{build}_{call}"' for build in ("default", "async"))
        parts.append(
            f'#[cfg(any({cfg}, feature = "control"))]\n'
            f"fn case_{call}<P: PeerPolicy>(policy: &P) {{\n    {body}\n}}\n"
        )
    return "\n".join(parts)


PUB_FN = re.compile(r"^(\s*)pub fn (\w+)\s*(?:<[^>]*>)?\s*\(")
MOD = re.compile(r"^(\s*)(?:pub(?:\([^)]*\))?\s+)?mod \w+\s*\{")


def params(text: str, open_at: int) -> str:
    depth = 0
    for i in range(open_at, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_at + 1 : i]
    raise ValueError("unbalanced parameter list")


def takes_ephemeral(plist: str) -> bool:
    for param in re.split(r",(?![^<\[(]*[>\])])", plist):
        if ":" not in param:
            continue
        name, ty = (s.strip() for s in param.split(":", 1))
        name = name.removeprefix("mut ").strip()
        if ty in ("Keypair", "Option<Keypair>") and (name == "e" or "ephemeral" in name):
            return True
    return False


def attributes_above(lines: list[str], index: int) -> list[str]:
    out = []
    i = index - 1
    while i >= 0 and lines[i].strip().startswith(("#[", "///", "//")):
        out.append(lines[i].strip())
        i -= 1
    return out


def gate_of(lines: list[str], index: int) -> str | None:
    if any(a.startswith("#[cfg") and 'feature = "test-vectors"' in a for a in attributes_above(lines, index)):
        return GATE_FEATURE
    indent = len(lines[index]) - len(lines[index].lstrip())
    for i in range(index - 1, -1, -1):
        m = MOD.match(lines[i])
        if m and len(m.group(1)) < indent:
            if "#[cfg(test)]" in attributes_above(lines, i):
                return GATE_CFG_TEST
            indent = len(m.group(1))
    return None


def source_problems() -> tuple[int, list[str]]:
    found: dict[tuple[str, str], str | None] = {}
    problems = []
    src = ROOT / "src"
    for path in sorted(src.rglob("*.rs")):
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line) + 1)
        for index, line in enumerate(lines):
            m = PUB_FN.match(line)
            if not m:
                continue
            if not takes_ephemeral(params(text, offsets[index] + m.end() - 1)):
                continue
            key = (path.relative_to(src).as_posix(), m.group(2))
            if key in found:
                problems.append(f"src/{key[0]}: `{key[1]}` defined twice with an ephemeral key")
            found[key] = gate_of(lines, index)
    for key, gate in sorted(found.items()):
        want = EPHEMERAL.get(key)
        if want is None:
            problems.append(f"src/{key[0]}: `{key[1]}` takes an ephemeral key and is not in EPHEMERAL")
        elif gate != want:
            problems.append(f"src/{key[0]}: `{key[1]}` is gated as {gate}, EPHEMERAL says {want}")
        else:
            print(f"ok   src/{key[0]}: `{key[1]}` ({gate})")
    for key in sorted(set(EPHEMERAL) - set(found)):
        problems.append(f"src/{key[0]}: `{key[1]}` is in EPHEMERAL and was not found")
    if not found:
        problems.append("no public function with an ephemeral key was found (the scan read nothing)")
    gated = {c for (_, f), g in EPHEMERAL.items() if g == GATE_FEATURE for c in CALLS if CALLS[c][0] == f}
    if len(CALLS) != sum(1 for g in EPHEMERAL.values() if g == GATE_FEATURE) or gated != set(CALLS):
        problems.append("CALLS does not have one fixture call per feature-gated entry of EPHEMERAL")
    return len(found), problems


def manifest_problems() -> tuple[int, list[str]]:
    features = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8")).get("features", {})
    problems = []
    checks = 0
    checks += 1
    if FEATURE not in features:
        problems.append(f"Cargo.toml has no feature `{FEATURE}`")
    checks += 1
    if FEATURE in features.get("default", []):
        problems.append(f"`{FEATURE}` is in `default`")
    for name, enables in features.items():
        if name == FEATURE:
            continue
        checks += 1
        for item in enables:
            if item in (FEATURE, f"dep:{FEATURE}") or item.endswith(f"/{FEATURE}"):
                problems.append(f"feature `{name}` enables `{FEATURE}` ({item})")
    return checks, problems


def write_fixture() -> Path:
    fixture = ROOT / "target" / "test-vectors-fixture"
    if fixture.exists():
        shutil.rmtree(fixture)
    fixture.mkdir(parents=True)
    lines = []
    for name, (enables, _) in CASES.items():
        deps = ", ".join(f'"alice-channel/{f}"' for f in enables)
        lines.append(f"{name} = [{deps}]")
    (fixture / "Cargo.toml").write_text(
        CARGO_TOML.format(root=ROOT.as_posix(), features="\n".join(lines)), encoding="utf-8"
    )
    (fixture / "lib.rs").write_text(lib_rs(), encoding="utf-8")
    shutil.copy(ROOT / "Cargo.lock", fixture / "Cargo.lock")
    return fixture


def check(fixture: Path, feature: str) -> subprocess.CompletedProcess[str]:
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    return subprocess.run(
        ["cargo", "check", "--lib", "--message-format", "short", "--features", feature],
        cwd=fixture,
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "CARGO_TARGET_DIR": str(target)},
    )


def main() -> int:
    scanned, problems = source_problems()
    ran, manifest = manifest_problems()
    problems += manifest
    ran += scanned
    expected = ran + len(CASES)
    fixture = write_fixture()
    for feature, (_, call) in CASES.items():
        out = check(fixture, feature)
        ran += 1
        tail = "\n".join(out.stderr.strip().splitlines()[-6:])
        if call is None:
            if out.returncode != 0:
                problems.append(f"{feature}: does not compile with `{FEATURE}`:\n{tail}")
            else:
                print(f"ok   {feature}: compiles with `{FEATURE}`")
            continue
        item, owner = CALLS[call]
        errors = [l for l in out.stderr.splitlines() if "error[E0599]" in l]
        if out.returncode == 0:
            problems.append(f"{feature}: `{owner}::{item}` resolved without `{FEATURE}`")
        elif not any(f"`{item}`" in l and re.search(rf"`[^`]*\b{owner}\b", l) for l in errors):
            problems.append(f"{feature}: failed without E0599 naming `{item}` of `{owner}`:\n{tail}")
        else:
            print(f"ok   {feature}: refused (E0599 `{owner}::{item}`)")
    for p in problems:
        print(f"FAIL {p}")
    print(f"test-vectors-gated: {ran} checks, {len(problems)} problems")
    if ran != expected or ran == 0 or scanned == 0:
        print(f"::error::ran {ran} of {expected} checks ({scanned} functions scanned)")
        return 1
    return 1 if problems else 0

if __name__ == "__main__":
    sys.exit(main())
