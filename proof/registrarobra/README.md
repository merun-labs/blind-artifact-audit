# Bitcoin Blockchain Provenance (RegistrarObra)

This directory contains independent prior-art proofs anchored in the **Bitcoin mainnet** via [RegistrarObra](https://registrarobra.com.br) (OpenTimestamps / Merkle root anchoring) for **`blind-artifact-audit` (`ZND-05`)**.

## Bitcoin Mainnet Anchor Summary

| Field | Value |
| :--- | :--- |
| **Bitcoin Block** | `#980431` |
| **Block Timestamp** | `2026-12-16 16:11:14 UTC` (`16/12/2026 13:11:14 BRT`) |
| **Block Hash** | `0000000000000000000064c7885363f3b21fab4d062dfe08822c59845a798615` |
| **Bitcoin Transaction (TXID)** | [`649e5a3540511b4a08b392751b2f48c07128f000c3e2c7defbe2efbcd43c861f`](https://mempool.space/tx/649e5a3540511b4a08b392751b2f48c07128f000c3e2c7defbe2efbcd43c861f) |
| **Declared Author / Holder** | `R. Morbeck` (`Merun Labs Ltda · CNPJ 42.879.955/0001-00`) |

## Anchored Artifacts (`v1.0.0` Prior Art)

| Artifact | SHA-256 | Certificates | OpenTimestamps Proof |
| :--- | :--- | :--- | :--- |
| `ZND-05_Adversarial_Blind_Artifact_Review_EN.pdf` *(v1.0 EN)* | `dc5e58eb8489ebae46be4096f4a29cfa16c19422718ce308d211c40356f7e642` | [`paper-en/`](paper-en/) (8 languages: `pt-BR`, `en`, `es`, `fr`, `it`, `de`, `zh-CN`, `ja`) | [`ots/prova-blockchain-arquivo-C1EF186E.ots`](ots/prova-blockchain-arquivo-C1EF186E.ots) |
| `ZND-05_Revisao_Cega_Adversarial_Artefatos_PT-BR.pdf` *(v1.0 PT-BR)* | `8afb86c098070f613050e57874c103923fd044f4c55f4a0f8e07c53242b1db6f` | [`paper-pt-br/`](paper-pt-br/) (8 languages: `pt-BR`, `en`, `es`, `fr`, `it`, `de`, `zh-CN`, `ja`) | [`ots/prova-blockchain-arquivo-F74D855C.ots`](ots/prova-blockchain-arquivo-F74D855C.ots) |
| `ZND-05_blind-artifact-audit_v1.0.0.zip` *(v1.0.0 source archive)* | `d1c99bb0e363ef568e9953f9541af89aa924ea340e84d41c617c3172937a53e6` | [`source-v1.0.0/`](source-v1.0.0/) (`en`) | [`ots/prova-blockchain-arquivo-94CB430C.ots`](ots/prova-blockchain-arquivo-94CB430C.ots) |

## Independent Verification (Zero Third-Party Trust Required)

### 1. Verify Online
- **Bitcoin Explorer (TX):** https://mempool.space/tx/649e5a3540511b4a08b392751b2f48c07128f000c3e2c7defbe2efbcd43c861f
- **Bitcoin Explorer (Block):** https://mempool.space/block/0000000000000000000064c7885363f3b21fab4d062dfe08822c59845a798615
- **RegistrarObra Public Portal:**
  - Paper EN: https://registrarobra.com.br/verificar?hash=dc5e58eb8489ebae46be4096f4a29cfa16c19422718ce308d211c40356f7e642
  - Paper PT-BR: https://registrarobra.com.br/verificar?hash=8afb86c098070f613050e57874c103923fd044f4c55f4a0f8e07c53242b1db6f
  - Source `v1.0.0`: https://registrarobra.com.br/verificar?hash=d1c99bb0e363ef568e9953f9541af89aa924ea340e84d41c617c3172937a53e6

### 2. Verify Independently via OpenTimestamps (`ots`)
```bash
# Requires opentimestamps-client (`pip install opentimestamps-client`)
ots verify proof/registrarobra/ots/prova-blockchain-arquivo-C1EF186E.ots -f /tmp/v10_anchored.pdf  # extract v1.0 via: git show 067da32:paper/ZND-05_Adversarial_Blind_Artifact_Review_EN.pdf
ots verify proof/registrarobra/ots/prova-blockchain-arquivo-F74D855C.ots -f /tmp/v10_anchored.pdf  # extract v1.0 via: git show 067da32:paper/ZND-05_Revisao_Cega_Adversarial_Artefatos_PT-BR.pdf
```

> **Version Provenance Note (`v1.0` Anchor vs. `v1.2` PDFs):** The SHA-256 digests and OpenTimestamps (`.ots`) proofs in this directory anchor the **initial `v1.0` release** prior to subsequent `v1.1`/`v1.2` academic revisions. To verify the `.ots` proofs against the exact anchored `v1.0` bytes, extract the `v1.0` file via `git show 067da32:paper/<file>.pdf > /tmp/v10.pdf` (when present in repository history) or use the original `v1.0` Zenodo archival zip rather than passing the revised `v1.2` PDF in `paper/`.
