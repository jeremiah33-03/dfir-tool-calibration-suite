# DFIR Tool Calibration & Degraded-Evidence Reproducibility Suite

Companion open-source calibration artifacts (MIT License) for the escrow-verifiable, TLP:CLEAR technical report:

**Forensic Tool Calibration, Controlled Persistence Analysis, and Degraded-Evidence Reconstruction of a Multi-Site Clinical Oncology Ransomware Incident (Version 1.0.0, 2026-12-08)**
- Version 1.0.0 DOI: https://doi.org/10.5281/zenodo.25083852
- Concept DOI (All Versions): https://doi.org/10.5281/zenodo.25083851
- Custody Receipt SHA-256: `3885c83546a2c1a04c7633b1942686c1b608d502c8cf7f2ef0ea34ef2a2111cc`
- Peer-Review Status: Pre-peer-review versioned technical deposit (independent blind review pending)

## What Is Included (Zero Case Media, Zero Malware)
1. `verify-public-bundle.py` — Self-contained synthetic contract-test fixture and schema/integrity validator.
2. `HEA1-DuckDB-Audit-Queries-v1.0.sql` — 24 reproducible analytical DuckDB SQL audit queries (zero silent `LIMIT` clauses).
3. `reproducers/extract_edge_utc_repro.md` — Clean-room 5-step reproduction procedure demonstrating the `javap`-verified missing UTC timezone assignment in `ExtractEdge.parseTimestamp()` on legacy ESE `WebCacheV01.dat` ingest.
4. `CITATION.cff` — Machine-readable citation metadata targeting Concept DOI `10.5281/zenodo.25083851`.

## What Is Explicitly Excluded
No physical disk images (`.Exx`), no raw forensic databases, no ransom-note binaries, and no personal, organizational, or patient identifiers are stored in this repository. Sealed raw media remain offline under controlled NDA or protective-order escrow.

## Quick Verification
`verify-public-bundle.py` validates the **complete 22-file Zenodo Version 1.0.0 archive** (`https://doi.org/10.5281/zenodo.25083852`) — STIX 2.1 schemas, ATT&CK mappings, Bayesian sensitivity tables, relative HTML links, Custody Receipt hashes, and all 24 SQL queries against its built-in synthetic contract-test fixture.

Because it checks all 22 release files in the same directory, copy or run it **from inside the extracted Zenodo Version 1.0.0 release directory**:

```bash
python3 -B verify-public-bundle.py
```

Running `verify-public-bundle.py` standalone inside this repository without the other Zenodo release files will fail with `FileNotFoundError`. `HEA1-DuckDB-Audit-Queries-v1.0.sql` and `reproducers/extract_edge_utc_repro.md` can be inspected standalone without downloading the full archive.

## Citation & Contact
Please cite using `CITATION.cff` (or DOI `10.5281/zenodo.25083852`). Accredited DFIR practitioners, tool maintainers, and reviewers may reach the archive custodian at `Jeremiah3303@proton.me` (OpenPGP: `7d494cbb3585b22345844954faa88695b34903f8`, `keys.openpgp.org`).

## License
Scripts and SQL templates in this repository are licensed under the MIT License (`LICENSE`). Prose, figures, JSON metadata, STIX 2.1 bundle, and ATT&CK Navigator layer on Zenodo are licensed under CC BY 4.0.
