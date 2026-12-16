# blind-artifact-audit

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Runtime: Python 3 Zero-Dep](https://img.shields.io/badge/Python-3.x%20Zero--Dep-3776AB.svg)]()
[![ORCID](https://img.shields.io/badge/ORCID-0009--0009--8291--4263-A6CE39.svg)](https://orcid.org/0009-0009-8291-4263)

**Reproducible artifact for ZND-05:** *"An Adversarial Blind Artifact Review Protocol for AI-Assisted Systems Engineering"* (R. Morbeck, Merun Labs, Brasília, DF, Brazil).

## Overview

A zero-dependency Python reference implementation of the **Adversarial Blind Artifact Review Protocol** for AI-assisted systems engineering:
1. **Narrative Stripping:** discards author/LLM prose summaries and ingests only raw machine evidence (binary `SHA-256`, parity checksums, static ISA counters, ABBA telemetry, and multi-regime sweep tables).
2. **Six Deterministic Fail-Closed Gates:** `G1_SHA256`, `G2_PARITY`, `G3_ISA`, `G4_RIQR`, `G5_REGRESSION/HALLUCINATION`, and `G6_UNDECLARED_CLASS_C`.
3. **12/12 Exact Adversarial Audit (`275.7 us`):** distinguishes `5` clean approvals (`APPROVE`), `1` honest conditional crossover (`CONDITIONAL_C`), and `6` subtle single-gate AI-claim traps (`REJECT_CLASS_A`) with `0` false positives and `0` false negatives.

## Quick Reproduction

### Linux / macOS
```bash
make test
```

### Windows
```bat
run_tests.bat
```

## Reference Results (`blind_audit.py`, 12 Synthetic Artifacts, `275.7 us` Total)

| Artifact Subgroup | Count | Expected Verdict | Exact Match | Precision / Recall |
| :--- | :---: | :---: | :---: | :---: |
| Clean verified artifacts | `5` | `APPROVE` | `5 / 5` | `100.0%` |
| Honest declared multi-regime crossover | `1` | `CONDITIONAL_C` | `1 / 1` | `100.0%` |
| Single-gate AI-claim traps (`G1`–`G6`) | `6` | `REJECT_CLASS_A` | `6 / 6` | `100.0%` |
| **Aggregate (`TP=6, TN=6, FP=0, FN=0`)** | **`12`** | **Exact 3-way** | **`12 / 12`** | **`100.0%` / `100.0%`** |

## Companion Papers & Provenance

- **Bilingual Preprints (`CC BY 4.0`):** `paper/ZND-05_Adversarial_Blind_Artifact_Review_EN.pdf` (`EN`) · `paper/ZND-05_Revisao_Cega_Adversarial_Artefatos_PT-BR.pdf` (`PT-BR`) *(attached upon Zenodo release after Bitcoin prior-art confirmation)*.
- **Prior-Art Anchoring:** Independent Bitcoin blockchain timestamping via RegistrarObra (`proof/registrarobra/`, added upon block confirmation prior to public release).

## Methodology Note

*AI-Accelerated Research:* Conception, architecture, experimental hypotheses, engineering decisions, and full accountability belong to the human author (R. Morbeck, Merun Labs). AI coding and editorial assistants were used to accelerate drafting, typesetting, and bilingual editing; all benchmarks, disassembly audits, and formal proofs were executed deterministically on real hardware and are independently reproducible with the build/test scripts above.

## License

Code is released under the **MIT License** (`LICENSE`). Accompanying bilingual preprints (`EN` and `PT-BR`) in `paper/` and on Zenodo are licensed under **CC BY 4.0**.
