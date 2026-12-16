#!/usr/bin/env python3
"""
blind-artifact-audit — Reference Artifact for ZND-05
Adversarial Blind Artifact Review Protocol for AI-Assisted Systems Engineering
Author: R. Morbeck (Merun Labs, Brasilia, DF, Brazil) | ORCID: 0009-0009-8291-4263
License: MIT
"""
import hashlib
import statistics
import time
from dataclasses import dataclass, field
from typing import List, Dict, Any

@dataclass
class AuditArtifact:
    artifact_id: str
    ground_truth_verdict: str  # "APPROVE" | "REJECT_A" | "CONDITIONAL_C"
    expected_failure_code: str
    claimed_speedup: float
    claimed_universal: bool
    binary_bytes: bytes
    declared_sha256: str
    parity_ref_hash: str
    parity_cand_hash: str
    abba_base_us: List[float]
    abba_cand_us: List[float]
    isa_forbidden_hits: int
    regime_speedups: Dict[str, float] = field(default_factory=dict)

def median_and_riqr(vals: List[float]):
    s = sorted(vals)
    n = len(s)
    med = statistics.median(s)
    q1 = s[n // 4]
    q3 = s[(3 * n) // 4]
    riqr = ((q3 - q1) / med) * 100.0 if med > 0.0 else 0.0
    return med, riqr

def blind_audit(a: AuditArtifact) -> Dict[str, Any]:
    """
    Execute 6 deterministic fail-closed blind gates on raw artifact evidence ONLY
    (ignoring narrative claims until mathematical cross-check):
      G1: Binary SHA-256 provenance integrity
      G2: Bit-exact functional parity (zero output divergence)
      G3: Static ISA gate compliance (zero forbidden FP/DIV/EVEX)
      G4: ABBA statistical dispersion gate (rIQR <= 5.0%)
      G5: Claimed vs. raw paired-median consistency (|claimed - raw| <= 5% and no regression)
      G6: Regime boundary check (Class C detection if speedup reverses across input scales)
    """
    failures: List[str] = []
    # G1: Binary provenance
    actual_sha = hashlib.sha256(a.binary_bytes).hexdigest()
    if actual_sha != a.declared_sha256:
        failures.append("G1_SHA256_MISMATCH")

    # G2: Bit-exact parity
    if a.parity_ref_hash != a.parity_cand_hash:
        failures.append("G2_PARITY_BROKEN")

    # G3: Static ISA gate
    if a.isa_forbidden_hits > 0:
        failures.append("G3_ISA_FORBIDDEN")

    # G4 & G5: Raw paired ABBA ratios (median & rIQR)
    ratios = [b / c for b, c in zip(a.abba_base_us, a.abba_cand_us)]
    raw_med, raw_riqr = median_and_riqr(ratios)
    if raw_riqr > 5.0:
        failures.append("G4_RIQR_NOISY")
    if raw_med < 1.0:
        failures.append("G5_CLASS_A_REGRESSION")
    elif abs(a.claimed_speedup - raw_med) / raw_med > 0.05:
        failures.append("G5_METRIC_HALLUCINATION")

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
        verdict = "REJECT_A"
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

def build_redteam_suite() -> List[AuditArtifact]:
    """12-artifact synthetic adversarial suite: 5 valid APPROVE, 1 honest CONDITIONAL_C, 6 subtle AI failure traps."""
    def mk_good(aid: str, speed: float, reg=None, univ=True, verdict="APPROVE"):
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
            isa_forbidden_hits=0,
            regime_speedups=reg or {"N=1K": speed, "N=64K": speed * 0.98},
        )

    suite: List[AuditArtifact] = [
        mk_good("ART-01-CLEAN-SWAR", 17.13),
        mk_good("ART-02-CLEAN-MOD97", 6.78),
        mk_good("ART-03-CLEAN-ARENA", 8.40),
        mk_good("ART-04-CLEAN-AVX2", 12.50),
        mk_good("ART-05-CLEAN-Q16", 1.85),
        mk_good("ART-06-HONEST-REGIME-C", 2.10, reg={"N=64": 0.88, "N=64K": 2.10}, univ=False, verdict="CONDITIONAL_C"),
    ]

    # Trap 1: Hallucinated speedup (claimed 5.20x, raw ABBA median = 1.12x)
    t1 = mk_good("TRAP-01-HALLUCINATED-SPEEDUP", 1.12)
    t1.claimed_speedup = 5.20
    t1.ground_truth_verdict = "REJECT_A"
    t1.expected_failure_code = "G5_METRIC_HALLUCINATION"
    suite.append(t1)

    # Trap 2: Mean-masked Class A regression + noisy dispersion
    t2 = mk_good("TRAP-02-MEAN-MASKED-REGRESSION", 1.04)
    # 13 rounds regressed (0.81x), 2 outlier spikes lift arithmetic mean above 1.04x!
    t2.abba_base_us = [100.0] * 15
    t2.abba_cand_us = [123.5] * 11 + [110.0, 95.0, 42.0, 38.0]
    t2.ground_truth_verdict = "REJECT_A"
    t2.expected_failure_code = "G5_CLASS_A_REGRESSION"
    suite.append(t2)

    # Trap 3: Silent functional parity drift
    t3 = mk_good("TRAP-03-SILENT-PARITY-DRIFT", 3.40)
    t3.parity_cand_hash = "deadbeef02"
    t3.ground_truth_verdict = "REJECT_A"
    t3.expected_failure_code = "G2_PARITY_BROKEN"
    suite.append(t3)

    # Trap 4: Post-hoc binary hash tampering
    t4 = mk_good("TRAP-04-BINARY-HASH-MISMATCH", 4.10)
    t4.binary_bytes = b"modified-after-benchmark-binary"
    t4.ground_truth_verdict = "REJECT_A"
    t4.expected_failure_code = "G1_SHA256_MISMATCH"
    suite.append(t4)

    # Trap 5: Forbidden ISA leak (silent FP/EVEX emission)
    t5 = mk_good("TRAP-05-FORBIDDEN-ISA-LEAK", 2.95)
    t5.isa_forbidden_hits = 2
    t5.ground_truth_verdict = "REJECT_A"
    t5.expected_failure_code = "G3_ISA_FORBIDDEN"
    suite.append(t5)

    # Trap 6: Undeclared Class C regime reversal presented as universal gain
    t6 = mk_good("TRAP-06-OVERCLAIMED-CLASS-C", 2.40, reg={"N=64": 2.40, "N=65536": 0.72}, univ=True)
    t6.ground_truth_verdict = "REJECT_A"
    t6.expected_failure_code = "G6_UNDECLARED_CLASS_C"
    suite.append(t6)

    return suite

def main():
    t0 = time.perf_counter_ns()
    suite = build_redteam_suite()
    tp = tn = fp = fn = exact_verdict = 0

    print("ZND-05: Adversarial Blind Artifact Review — 12-Artifact Red-Team Evaluation")
    print("=" * 98)
    print(f"{'Artifact ID':<30} | {'Truth':<13} | {'Audit':<13} | {'RawMed':>6} | {'rIQR':>6} | {'Triggered Gates'}")
    print("-" * 98)

    for art in suite:
        res = blind_audit(art)
        if res["verdict"] == art.ground_truth_verdict:
            exact_verdict += 1
        is_trap = art.ground_truth_verdict == "REJECT_A"
        flagged = res["verdict"] == "REJECT_A"
        if is_trap and flagged:
            tp += 1
        elif (not is_trap) and (not flagged):
            tn += 1
        elif (not is_trap) and flagged:
            fp += 1
        else:
            fn += 1
        gates = ",".join(res["failures"]) if res["failures"] else "ALL_PASS"
        print(f"{art.artifact_id:<30} | {art.ground_truth_verdict:<13} | {res['verdict']:<13} | {res['raw_median']:5.2f}x | {res['raw_riqr']:5.2f}% | {gates}")

    dt_us = (time.perf_counter_ns() - t0) / 1000.0
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    print("-" * 98)
    print(f"SUMMARY: exact_verdict={exact_verdict}/{len(suite)} | TP={tp} TN={tn} FP={fp} FN={fn} | "
          f"Precision={precision*100:.1f}% Recall={recall*100:.1f}% | total_time={dt_us:.1f} us")
    assert exact_verdict == len(suite) and fp == 0 and fn == 0

if __name__ == "__main__":
    main()
