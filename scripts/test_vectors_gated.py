#!/usr/bin/env python3
"""Every public function that takes a fixed ephemeral key exists only with the cargo feature
`test-vectors`: a reused ephemeral key voids the handshake's guarantees (Noise rev 34 sections 5.3 and
14), so no build that ships may reach one. This checks that:

- the source: every public function under src/ (free functions, inherent and trait `impl` methods, public
  trait declarations, with any `const` / `async` / `unsafe` qualifier) with a parameter whose type holds a key
  (`Keypair`, or `[u8; N]` with N = 32 or a const of value 32, or an N this crate cannot resolve), whatever
  the parameter is called, or whose name contains `ephemeral`, is in exactly one of EPHEMERAL (gated as listed there: a `cfg` naming
  `feature = "test-vectors"` on the function or around it, or a `cfg(test)` scope, not public API) or
  NOT_EPHEMERAL (with the reason it does not take an ephemeral key), keyed by file and `Type::function`.
  The signatures are read by parsing the source with syn (scripts/sigscan, modules followed from lib.rs;
  a file no module reaches, a `#[path]` module or a source that does not parse is a failure), not by
  matching text. A function found and not listed, a listed one not found, one in both tables, a wrong gate,
  a reason under 12 characters, or 0 read or found is a failure. A self-check runs the scan on synthetic
  sources, one fixed-ephemeral function per form a text match misses (parameter named `kp`, `[u8; 32]`, a
  const length, a foreign length, `const fn`, `async fn`, `unsafe fn`, generics over several lines,
  `Option<Keypair>`, a trait impl, `ephemeral` in the name with a `&[u8]` key, a file module), an
  EPHEMERAL function without its gate, and on the real source with a stale row; it fails unless
  each is reported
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
    ("anonymous.rs", "Initiate::start_with_ephemeral"): GATE_FEATURE,
    ("anonymous.rs", "Respond::with_ephemeral"): GATE_FEATURE,
    ("noise/nk.rs", "NkHandshakeState::initiator_with_ephemeral"): GATE_FEATURE,
    ("noise/nk.rs", "NkHandshakeState::responder_with_ephemeral"): GATE_FEATURE,
    ("noise/nk.rs", "set"): GATE_CFG_TEST,
    ("noise.rs", "HandshakeState::initiator_with_ephemeral"): GATE_FEATURE,
    ("noise.rs", "HandshakeState::responder_with_ephemeral"): GATE_FEATURE,
    ("datagram.rs", "Initiator::start_with_ephemeral"): GATE_FEATURE,
    ("datagram.rs", "Responder::respond_with_ephemeral"): GATE_FEATURE,
}

# public functions that take a key and do not take an ephemeral one, with the reason
NOT_EPHEMERAL = {
    ("anonymous.rs", "Initiate::start"): "the responder's public static key; the ephemeral key is drawn inside",
    ("anonymous.rs", "Respond::new"): "the responder's long-term static key; the ephemeral key is drawn inside",
    ("anonymous.rs", "accept_messages"): "the responder's long-term static key for each accepted handshake",
    ("lib.rs", "Credential::new"): "the node's long-term Noise static key",
    ("lib.rs", "sign_handshake"): "the handshake hash to sign, not a key",
    ("noise/nk.rs", "NkHandshakeState::initiator"): "the responder's public static key (rs); the ephemeral key is drawn inside",
    ("noise/nk.rs", "NkHandshakeState::responder"): "the responder's long-term static key; the ephemeral key is drawn inside",
    ("noise/suspend.rs", "ChannelId::of_handshake_hash"): "the handshake hash a suspend token is bound to, not a key",
    ("noise/suspend.rs", "SuspendKey::from_bytes"): "the host's long-term suspend key from its own secret storage",
    ("noise.rs", "Keypair::from_secret"): "builds a static key pair from stored secret bytes; a handshake draws its ephemeral key itself and takes a Keypair here only through the gated *_with_ephemeral constructors",
    ("noise.rs", "HandshakeState::initiator"): "the initiator's long-term static key and the responder's public key; the ephemeral key is drawn inside",
    ("noise.rs", "HandshakeState::responder"): "the responder's long-term static key; the ephemeral key is drawn inside",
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


# the names of key types besides 32-byte arrays (the scanner looks through references, Option and tuples)
KEY_TYPES = ["Keypair"]
SIGSCAN = ROOT / "scripts" / "sigscan"


def sigscan(src: Path) -> tuple[int, dict[tuple[str, str], list[str]], list[str]]:
    """the public functions under `src` that take a key or have `ephemeral` in their name, read by parsing the source with syn
    (scripts/sigscan): (functions read, (file, qualified name) -> cfg attributes, problems)"""
    args = ["cargo", "run", "--quiet", "--release", "--locked", "--manifest-path", str(SIGSCAN / "Cargo.toml"),
            "--target-dir", str(ROOT / "target" / "sigscan"), "--", str(src), "--name-contains", "ephemeral"]
    for k in KEY_TYPES:
        args += ["--key-type", k]
    out = subprocess.run(args, capture_output=True, text=True, check=False)
    found: dict[tuple[str, str], list[str]] = {}
    problems = []
    read = 0
    for line in out.stdout.splitlines():
        f = line.split("\t")
        if f[0] == "fn":
            key = (f[1], f[3])
            if key in found:
                problems.append(f"src/{key[0]}: `{key[1]}` defined twice with a key parameter")
            found[key] = [g for g in f[4].split(";") if g]
        elif f[0] == "problem":
            problems.append(f"sigscan: {f[1]}")
        elif f[0] == "scanned":
            read = int(f[1])
    if out.returncode != 0 and not problems:
        problems.append(f"sigscan exited {out.returncode}: {out.stderr.strip()[-400:]}")
    return read, found, problems


def gate_of(cfgs: list[str]) -> str | None:
    """the feature gate (a cfg on the function or around it naming the feature), else a `cfg(test)` scope"""
    if any('feature = "test-vectors"' in c for c in cfgs):
        return GATE_FEATURE
    if any(re.fullmatch(r"cfg \(test\)", c) for c in cfgs):
        return GATE_CFG_TEST
    return None


def source_problems(src: Path | None = None) -> tuple[int, list[str]]:
    read, raw, problems = sigscan(ROOT / "src" if src is None else src)
    found = {key: gate_of(cfgs) for key, cfgs in raw.items()}
    for key in sorted(set(EPHEMERAL) & set(NOT_EPHEMERAL)):
        problems.append(f"src/{key[0]}: `{key[1]}` is in both EPHEMERAL and NOT_EPHEMERAL")
    for key, reason in sorted(NOT_EPHEMERAL.items()):
        if len(reason) < 12:
            problems.append(f"src/{key[0]}: `{key[1]}`: NOT_EPHEMERAL reason under 12 characters")
    for key, gate in sorted(found.items()):
        want = EPHEMERAL.get(key)
        if want is None and key in NOT_EPHEMERAL:
            print(f"ok   src/{key[0]}: `{key[1]}` (not ephemeral: {NOT_EPHEMERAL[key]})")
        elif want is None:
            problems.append(f"src/{key[0]}: `{key[1]}` takes a key and is in neither EPHEMERAL nor NOT_EPHEMERAL")
        elif gate != want:
            problems.append(f"src/{key[0]}: `{key[1]}` is gated as {gate}, EPHEMERAL says {want}")
        else:
            print(f"ok   src/{key[0]}: `{key[1]}` ({gate})")
    if src is None:
        for key in sorted((set(EPHEMERAL) | set(NOT_EPHEMERAL)) - set(found)):
            problems.append(f"src/{key[0]}: `{key[1]}` is listed and was not found with a key parameter")
    if read == 0 or not found:
        problems.append(f"the scan read {read} functions and found {len(found)} with a key parameter")
    gated = {f"{owner}::{item}" for item, owner in CALLS.values()}
    if gated != {name for (_, name), g in EPHEMERAL.items() if g == GATE_FEATURE} or len(gated) != len(CALLS):
        problems.append("CALLS does not have one fixture call per feature-gated entry of EPHEMERAL")
    print(f"scanned {read} public functions, {len(found)} take a key")
    return len(found), problems


# fixed-ephemeral functions written the ways a text match misses: each must be reported as unlisted
TOOTH = {
    "keypair_kp": "pub struct I;\nimpl I {\n    pub fn start_with_kp(responder: [u8; 4], kp: Keypair) -> Self {\n        todo!()\n    }\n}\n",
    "bytes": "pub fn start_with_bytes(peer: &[u8], kp: [u8; 32]) -> u8 {\n    0\n}\n",
    "const_len": "pub const DH_LEN: usize = 32;\npub fn start_fixed(e: [u8; DH_LEN]) {}\n",
    "const_fn": "pub const fn from_bytes(b: [u8; 32]) -> u8 {\n    0\n}\n",
    "async_fn": "pub async fn go(kp: Keypair) {}\n",
    "unsafe_fn": "pub unsafe fn go(kp: &Keypair) {}\n",
    "multiline_generics": "pub fn x<\n    T,\n>(t: T, kp: Option<Keypair>) {}\n",
    "trait_impl": "pub struct K;\nimpl From<[u8; 32]> for K {\n    fn from(b: [u8; 32]) -> Self {\n        K\n    }\n}\n",
    "named": "pub fn start_with_ephemeral(e: &[u8]) {}\n",
    "foreign_len": "pub fn start(e: [u8; other_crate::LEN]) {}\n",
    "impl_trait": "pub fn go(e: impl Into<Keypair>) {}\n",
    "generic_bound": "pub fn go<E: Into<Keypair>>(e: E) {}\n",
    "where_bound": "pub fn go<E>(e: E)\nwhere\n    E: Into<Keypair>,\n{\n}\n",
    "impl_generic": "pub struct W<T>(T);\nimpl<T: Into<Keypair>> W<T> {\n    pub fn new(t: T) -> Self {\n        W(t)\n    }\n}\n",
    "dyn_bound": "pub fn go(e: Box<dyn AsRef<[u8; 32]>>) {}\n",
    "assoc_type": "pub fn go(e: impl Iterator<Item = Keypair>) {}\n",
    "bound_cycle": "pub fn go<E: Into<E>>(e: E) {}\n",
    "alias_key": "pub type Held = Keypair;\npub fn go(e: Held) {}\n",
    "alias_array": "pub type Secret = [u8; 32];\npub fn go(e: &Secret) {}\n",
    "alias_twice": "pub mod a {\n    pub type S = u64;\n}\npub mod b {\n    pub type S = u8;\n}\npub fn go(e: S) {}\n",
    "alias_path": "pub mod m {\n    pub type K = super::Keypair;\n}\npub fn go(e: m::K) {}\n",
    "self_in_impl": "pub struct Keypair;\nimpl Keypair {\n    pub fn same(&self, other: Self) -> bool {\n        true\n    }\n}\n",
    "file_module": None,
}


def self_check(scan=None) -> tuple[int, list[str]]:
    """the scan reports each TOOTH function as unlisted (it parses the source, so qualifiers, line breaks,
    const lengths, trait impls and file modules do not hide a key parameter)"""
    import tempfile

    scan = source_problems if scan is None else scan

    problems = []
    for name, body in TOOTH.items():
        with tempfile.TemporaryDirectory() as d:
            src = Path(d)
            if body is None:
                (src / "lib.rs").write_text("pub mod inner;\n", encoding="utf-8")
                (src / "inner.rs").write_text("pub fn start(kp: Keypair) {}\n", encoding="utf-8")
            else:
                (src / "lib.rs").write_text(body, encoding="utf-8")
            _, found = scan(src)
        if not any("in neither EPHEMERAL nor NOT_EPHEMERAL" in p for p in found):
            problems.append(f"self-check: the scan did not report the `{name}` tooth as unlisted: {found}")
        else:
            print(f"ok   self-check: `{name}` tooth reported")
    # a listed function that is gone is reported (a stale row would otherwise hide a renamed one)
    # an EPHEMERAL function without its gate is reported
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "lib.rs").write_text("pub mod datagram;\n", encoding="utf-8")
        (Path(d) / "datagram.rs").write_text("pub struct Initiator;\nimpl Initiator {\n    pub fn start_with_ephemeral(ephemeral: Keypair) {}\n}\n", encoding="utf-8")
        _, found = scan(Path(d))
    if not any("is gated as None" in p for p in found):
        problems.append(f"self-check: an ungated EPHEMERAL function was not reported: {found}")
    else:
        print("ok   self-check: ungated EPHEMERAL function reported")
    # an item macro the scan cannot expand is reported, both when its tokens hold `fn` and when it comes from
    # outside the source
    for label, body, needle in (
        ("macro_rules holding fn", "macro_rules! m {\n    () => {\n        pub fn go(e: [u8; 32]) {}\n    };\n}\nm!();\n", "holds `fn`"),
        ("outside macro call", "other_crate::make_setup!(Go);\n", "is defined outside the source"),
    ):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "lib.rs").write_text(body, encoding="utf-8")
            _, found = scan(Path(d))
        if not any(needle in p for p in found):
            problems.append(f"self-check: an item macro ({label}) was not reported: {found}")
        else:
            print(f"ok   self-check: item macro ({label}) reported")
    phantom = ("noise.rs", "HandshakeState::removed_since")
    NOT_EPHEMERAL[phantom] = "a row for a function that does not exist"
    try:
        _, found = scan()
    finally:
        del NOT_EPHEMERAL[phantom]
    if not any("`HandshakeState::removed_since` is listed and was not found" in p for p in found):
        problems.append(f"self-check: a stale NOT_EPHEMERAL row was not reported: {found}")
    else:
        print("ok   self-check: stale row reported")
    return len(TOOTH) + EXTRA_CHECKS, problems


# checks the self-check runs besides one per TOOTH: the ungated EPHEMERAL function, two item macros, the stale row
EXTRA_CHECKS = 4

# what the self-check looks for in a scan's report, per check (a canned report holds them all)
SELF_CHECK_NEEDLES = ['in neither EPHEMERAL nor NOT_EPHEMERAL', 'is gated as None', 'holds `fn`', 'is defined outside the source', '`HandshakeState::removed_since` is listed and was not found']


def self_check_bites() -> tuple[int, list[str]]:
    """the self-check's own comparison fails when a scan reports nothing, and when a scan misses one tooth only
    (so a self-check that passed whatever the scan said would be caught)"""
    problems = []
    every = [f"x {n} y" for n in SELF_CHECK_NEEDLES]
    total = len(TOOTH) + EXTRA_CHECKS
    _, none = self_check(lambda src=None: (0, []))
    if len(none) != total:
        problems.append(f"self-check bite: a scan that reports nothing gave {len(none)} of {total} failures")
    first = next(b for b in TOOTH.values() if b is not None)

    def missing_one(src=None):
        if src is not None and (Path(src) / "lib.rs").read_text(encoding="utf-8") == first:
            return 1, []
        return 1, every

    _, one = self_check(missing_one)
    if len(one) != 1:
        problems.append(f"self-check bite: a scan that misses one tooth gave {len(one)} failures, not 1")
    if not problems:
        print("ok   self-check bites: nothing reported -> all fail, one tooth missed -> 1 fails")
    return 2, problems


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
    teeth, tooth_problems = self_check()
    problems += tooth_problems
    scanned += teeth
    bites, bite_problems = self_check_bites()
    problems += bite_problems
    scanned += bites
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
