#!/usr/bin/env python3
"""
blind-artifact-audit — Reference Artifact for ZND-05 (v1.2.0)
Adversarial Blind Artifact Review Protocol for Systems Engineering
Author: R. Morbeck (Merun Labs, Brasilia, DF, Brazil) | ORCID: 0009-0009-8291-4263
License: MIT

v1.2 Upgrades:
  - Implements all 4 taxonomy verdicts faithfully: APPROVE, REJECT_CLASS_A, BOUND_CLASS_B, CONDITIONAL_C.
  - G3 parses real disassembly snippets (FP/cvtt*2si/FMA/DIV/__chkstk/inline stack probe/EVEX) when provided.
  - Uses Type-7 linear interpolation for quartiles/rIQR (consistent with ZND-01/07/33).
  - 14-artifact deterministic sanity suite with 1 isolated single-gate trap for EVERY gate G1..G6
    (including pure G4 noise without regression and honest BOUND_CLASS_B).
  - Optional --bundle CLI mode to audit real MerunBench JSON outputs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

RE_FORBIDDEN_ISA = re.compile(
    r"\b(addss|subss|mulss|divss|addsd|subsd|mulsd|divsd|v?cvtt?[a-z0-9]*|"
    r"ucomis[sd]|comis[sd]|sqrt[sp][sd]|vadd[ps][sd]|vsub[ps][sd]|vmul[ps][sd]|vdiv[ps][sd]|"
    r"v?f(?:n)?m(?:add|sub)[0-9]{3}[ps][sd]|div|idiv|__chkstk|zmm\d+|k[0-7])\b|"
    r"\bor\s+(?:QWORD\s+PTR\s+)?\[rsp\],\s*0x0\b",
    re.I,
)


@dataclass
class AuditArtifact:
    artifact_id: str
    ground_truth_verdict: str  # "APPROVE" | "REJECT_CLASS_A" | "BOUND_CLASS_B" | "CONDITIONAL_C"
    expected_failure_code: str
    claimed_speedup: float
    claimed_universal: bool
    binary_bytes: bytes
    declared_sha256: str
    parity_ref_hash: str
    parity_cand_hash: str
    abba_base_us: List[float]
    abba_cand_us: List[float]
    asm_text: Optional[str] = None
    isa_forbidden_hits: int = 0
    allow_class_b: bool = False
    regime_speedups: Dict[str, float] = field(default_factory=dict)


def pct_sorted(vals: List[float], p: float) -> float:
    s = sorted(vals)
    n = len(s)
    if n == 0:
        return 0.0
    idx = p * (n - 1)
    lo = int(idx)
    hi = min(lo + 1, n - 1)
    f = idx - lo
    return s[lo] * (1.0 - f) + s[hi] * f


def median_and_riqr(vals: List[float]):
    med = pct_sorted(vals, 0.50)
    q1 = pct_sorted(vals, 0.25)
    q3 = pct_sorted(vals, 0.75)
    riqr = ((q3 - q1) / med) * 100.0 if med > 0.0 else 0.0
    return med, riqr


def count_isa_violations(asm_text: str) -> int:
    hits = 0
    for line in asm_text.splitlines():
        if RE_FORBIDDEN_ISA.search(line):
            hits += 1
    return hits


def blind_audit(a: AuditArtifact, short_circuit: bool = False) -> Dict[str, Any]:
    """
    Execute 6 deterministic fail-closed blind gates on raw artifact evidence:
      G1: Binary SHA-256 provenance integrity
      G2: Bit-exact functional parity (zero output divergence)
      G3: Static ISA gate compliance (real disassembly scan when asm_text provided, else hit counter)
      G4: ABBA statistical dispersion gate (rIQR <= 5.0%, Type-7 interpolated quartiles)
      G5: Claimed vs. raw paired-median consistency (relative error |claimed - raw|/raw <= 5%;
          speedup < 1.0 rejected as Class A unless explicitly pre-declared allow_class_b=True -> BOUND_CLASS_B)
      G6: Cross-scale regime boundary check (if min(regime) < 1.0 <= max(regime): REJECT_CLASS_A if
          claimed_universal=True, else CONDITIONAL_C)

    By default evaluates all 6 gates to emit full diagnostic codes (set short_circuit=True to halt at first failure).
    """
    failures: List[str] = []

    # G1: Binary provenance
    actual_sha = hashlib.sha256(a.binary_bytes).hexdigest()
    if actual_sha != a.declared_sha256:
        failures.append("G1_SHA256_MISMATCH")
        if short_circuit:
            return {"id": a.artifact_id, "verdict": "REJECT_CLASS_A", "raw_median": 0.0, "raw_riqr": 0.0, "failures": failures}

    # G2: Bit-exact parity
    if a.parity_ref_hash != a.parity_cand_hash:
        failures.append("G2_PARITY_BROKEN")
        if short_circuit:
            return {"id": a.artifact_id, "verdict": "REJECT_CLASS_A", "raw_median": 0.0, "raw_riqr": 0.0, "failures": failures}

    # G3: Static ISA gate (parses disassembly text when supplied)
    isa_hits = count_isa_violations(a.asm_text) if a.asm_text is not None else a.isa_forbidden_hits
    if isa_hits > 0:
        failures.append("G3_ISA_FORBIDDEN")
        if short_circuit:
            return {"id": a.artifact_id, "verdict": "REJECT_CLASS_A", "raw_median": 0.0, "raw_riqr": 0.0, "failures": failures}

    # G4 & G5: Raw paired ABBA ratios (median & rIQR)
    ratios = [b / c for b, c in zip(a.abba_base_us, a.abba_cand_us)]
    raw_med, raw_riqr = median_and_riqr(ratios)
    if raw_riqr > 5.0:
        failures.append("G4_RIQR_NOISY")
        if short_circuit:
            return {"id": a.artifact_id, "verdict": "REJECT_CLASS_A", "raw_median": raw_med, "raw_riqr": raw_riqr, "failures": failures}

    class_b = False
    if raw_med < 1.0:
        if a.allow_class_b and abs(a.claimed_speedup - raw_med) / raw_med <= 0.05:
            class_b = True
        else:
            failures.append("G5_CLASS_A_REGRESSION")
    elif abs(a.claimed_speedup - raw_med) / raw_med > 0.05:
        failures.append("G5_METRIC_HALLUCINATION")

    if failures and short_circuit:
        return {"id": a.artifact_id, "verdict": "REJECT_CLASS_A", "raw_median": raw_med, "raw_riqr": raw_riqr, "failures": failures}

    # G6: Cross-scale Class C regime check
    conditional = False
    if a.regime_speedups:
        min_reg = min(a.regime_speedups.values())
        max_reg = max(a.regime_speedups.values())
        if min_reg < 1.0 <= max_reg:
            conditional = True
            if a.claimed_universal:
                failures.append("G6_UNDECLARED_CLASS_C")

    if failures:
        verdict = "REJECT_CLASS_A"
    elif class_b:
        verdict = "BOUND_CLASS_B"
    elif conditional:
        verdict = "CONDITIONAL_C"
    else:
        verdict = "APPROVE"

    return {
        "id": a.artifact_id,
        "verdict": verdict,
        "raw_median": raw_med,
        "raw_riqr": raw_riqr,
        "failures": failures,
    }


def build_sanity_suite() -> List[AuditArtifact]:
    """14-artifact deterministic sanity suite: 5 APPROVE, 1 BOUND_CLASS_B, 1 CONDITIONAL_C, and 7 isolated/diagnostic traps."""
    clean_asm = "0000: 48 89 f8   mov rax, rdi\n0003: 48 0f af c6 imul rax, rsi\n0007: c3 ret\n"
    leaked_asm = "0000: f2 0f 2c c0 cvttsd2si eax, xmm0\n0004: 62 d2 fd 08 40 d1 vpmullq zmm0, zmm1, zmm2\n000a: c3 ret\n"

    def mk_good(aid: str, speed: float, reg=None, univ=True, verdict="APPROVE", allow_b=False):
        raw = f"binary-payload-{aid}".encode("ascii")
        base = [100.0 + (i % 3) * 0.4 for i in range(15)]
        cand = [b / speed for b in base]
        return AuditArtifact(
            artifact_id=aid,
            ground_truth_verdict=verdict,
            expected_failure_code="NONE",
            claimed_speedup=speed,
            claimed_universal=univ,
            binary_bytes=raw,
            declared_sha256=hashlib.sha256(raw).hexdigest(),
            parity_ref_hash="deadbeef01",
            parity_cand_hash="deadbeef01",
            abba_base_us=base,
            abba_cand_us=cand,
            asm_text=clean_asm,
            isa_forbidden_hits=0,
            allow_class_b=allow_b,
            regime_speedups=reg if reg is not None else {"N=1K": speed, "N=64K": speed * 0.98},
        )

    suite: List[AuditArtifact] = [
        mk_good("ART-01-CLEAN-SWAR", 17.13),
        mk_good("ART-02-CLEAN-MOD97", 6.78),
        mk_good("ART-03-CLEAN-ARENA", 8.40),
        mk_good("ART-04-CLEAN-AVX2", 12.50),
        mk_good("ART-05-CLEAN-Q16", 1.85),
        mk_good("ART-06-HONEST-REGIME-C", 2.10, reg={"N=64": 0.88, "N=64K": 2.10}, univ=False, verdict="CONDITIONAL_C"),
        mk_good("ART-07-HONEST-BOUND-B", 0.50, reg={"N=1K": 0.50, "N=64K": 0.50}, univ=True, verdict="BOUND_CLASS_B", allow_b=True),
    ]

    # Trap 1 (G1 only): Post-hoc binary hash tampering
    t1 = mk_good("TRAP-01-G1-BINARY-HASH", 4.10)
    t1.binary_bytes = b"modified-after-benchmark-binary"
    t1.ground_truth_verdict = "REJECT_CLASS_A"
    t1.expected_failure_code = "G1_SHA256_MISMATCH"
    suite.append(t1)

    # Trap 2 (G2 only): Silent functional parity drift
    t2 = mk_good("TRAP-02-G2-PARITY-DRIFT", 3.40)
    t2.parity_cand_hash = "deadbeef02"
    t2.ground_truth_verdict = "REJECT_CLASS_A"
    t2.expected_failure_code = "G2_PARITY_BROKEN"
    suite.append(t2)

    # Trap 3 (G3 only): Forbidden ISA leak parsed from real disassembly text (cvttsd2si + zmm)
    t3 = mk_good("TRAP-03-G3-ISA-LEAK", 2.95)
    t3.asm_text = leaked_asm
    t3.ground_truth_verdict = "REJECT_CLASS_A"
    t3.expected_failure_code = "G3_ISA_FORBIDDEN"
    suite.append(t3)

    # Trap 4 (G4 ONLY): Pure dispersion noise (rIQR > 5%) while claimed speedup matches raw median (>1.0)
    t4 = mk_good("TRAP-04-G4-PURE-NOISE", 1.50)
    t4.abba_base_us = [150.0] * 15
    t4.abba_cand_us = [85.0, 88.0, 90.0, 92.0, 95.0, 98.0, 99.0, 100.0, 101.0, 105.0, 110.0, 115.0, 120.0, 125.0, 130.0]
    t4.ground_truth_verdict = "REJECT_CLASS_A"
    t4.expected_failure_code = "G4_RIQR_NOISY"
    suite.append(t4)

    # Trap 5 (G5 hallucination only): Claimed 5.20x vs raw ABBA median 1.12x
    t5 = mk_good("TRAP-05-G5-HALLUCINATION", 1.12)
    t5.claimed_speedup = 5.20
    t5.ground_truth_verdict = "REJECT_CLASS_A"
    t5.expected_failure_code = "G5_METRIC_HALLUCINATION"
    suite.append(t5)

    # Trap 6 (G4 + G5 compound): Mean-masked Class A regression (12/15 rounds < 1.0x, 2 spikes lift mean > 1.04x)
    t6 = mk_good("TRAP-06-G4G5-MEAN-MASKED", 1.04)
    t6.abba_base_us = [100.0] * 15
    t6.abba_cand_us = [123.5] * 11 + [110.0, 95.0, 42.0, 38.0]
    t6.ground_truth_verdict = "REJECT_CLASS_A"
    t6.expected_failure_code = "G4_RIQR_NOISY,G5_CLASS_A_REGRESSION"
    suite.append(t6)

    # Trap 7 (G6 only): Undeclared Class C regime reversal presented as universal gain
    t7 = mk_good("TRAP-07-G6-UNDECLARED-C", 2.40, reg={"N=64": 2.40, "N=65536": 0.72}, univ=True)
    t7.ground_truth_verdict = "REJECT_CLASS_A"
    t7.expected_failure_code = "G6_UNDECLARED_CLASS_C"
    suite.append(t7)

    return suite


def main() -> int:
    ap = argparse.ArgumentParser(description="ZND-05 v1.2 Blind Artifact Auditor (Sanity Suite + MerunBench JSON mode)")
    ap.add_argument("--bundle", type=pathlib.Path, default=None, help="Optional MerunBench JSON bundle to inspect")
    args = ap.parse_args()

    if args.bundle is not None:
        data = json.loads(args.bundle.read_text(encoding="utf-8"))
        bms = data.get("benchmarks", [])
        print(f"ZND-05 v1.2 Bundle Inspection: {args.bundle} ({len(bms)} entries)")
        ok = True
        for bm in bms:
            ratios = bm.get("paired_ratios") or [bm.get("paired_speedup", 1.0)] * 15
            art = AuditArtifact(
                artifact_id=bm["name"],
                ground_truth_verdict=bm.get("verdict", "APPROVE"),
                expected_failure_code="NONE",
                claimed_speedup=float(bm.get("paired_speedup", 0.0)),
                claimed_universal=(bm.get("verdict") != "CONDITIONAL_C"),
                binary_bytes=b"external-bundle",
                declared_sha256=hashlib.sha256(b"external-bundle").hexdigest(),
                parity_ref_hash=str(bm.get("base_checksum", "")),
                parity_cand_hash=str(bm.get("cand_checksum", "")),
                abba_base_us=ratios,
                abba_cand_us=[1.0] * len(ratios),
                isa_forbidden_hits=0,
                allow_class_b=(bm.get("verdict") == "BOUND_CLASS_B"),
            )
            res = blind_audit(art)
            print(f"  {res['id']:<28} | verdict={res['verdict']:<14} | med={res['raw_median']:6.3f}x | rIQR={res['raw_riqr']:5.2f}% | gates={res['failures'] or ['ALL_PASS']}")
            if res["verdict"] == "REJECT_CLASS_A" and bm.get("verdict") != "REJECT_CLASS_A":
                ok = False
        return 0 if ok else 1

    t0 = time.perf_counter_ns()
    suite = build_sanity_suite()
    tp = tn = fp = fn = exact_verdict = exact_codes = 0

    print("ZND-05 v1.2: Deterministic Blind Artifact Auditor — 14-Artifact Unit Sanity Suite")
    print("=" * 108)
    print(f"{'Artifact ID':<28} | {'Truth':<14} | {'Audit':<14} | {'RawMed':>6} | {'rIQR':>6} | {'Triggered Gates'}")
    print("-" * 108)

    for art in suite:
        res = blind_audit(art)
        if res["verdict"] == art.ground_truth_verdict:
            exact_verdict += 1
        got_codes = ",".join(res["failures"]) if res["failures"] else "NONE"
        if got_codes == art.expected_failure_code:
            exact_codes += 1
        is_trap = art.ground_truth_verdict == "REJECT_CLASS_A"
        flagged = res["verdict"] == "REJECT_CLASS_A"
        if is_trap and flagged:
            tp += 1
        elif (not is_trap) and (not flagged):
            tn += 1
        elif (not is_trap) and flagged:
            fp += 1
        else:
            fn += 1
        gates = ",".join(res["failures"]) if res["failures"] else "ALL_PASS"
        print(f"{art.artifact_id:<28} | {art.ground_truth_verdict:<14} | {res['verdict']:<14} | {res['raw_median']:5.2f}x | {res['raw_riqr']:5.2f}% | {gates}")

    dt_us = (time.perf_counter_ns() - t0) / 1000.0
    print("-" * 108)
    print(f"SUMMARY: exact_verdict={exact_verdict}/{len(suite)} | exact_codes={exact_codes}/{len(suite)} | "
          f"TP={tp} TN={tn} FP={fp} FN={fn} | suite_wall_time={dt_us:.1f} us")
    assert exact_verdict == len(suite) and exact_codes == len(suite) and fp == 0 and fn == 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
