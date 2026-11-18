# pqc-scanner

![pqc-scan demo](docs/assets/demo.svg)


[![CI](https://github.com/Pyhroff/pqc-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Pyhroff/pqc-scanner/actions/workflows/ci.yml)

**Static analysis tool that detects quantum-vulnerable cryptography and recommends NIST PQC replacements.**

```bash
pqc-scan scan ./my-service            # find all vulnerable crypto
pqc-scan scan ./my-service -f html    # generate HTML report
pqc-scan scan ./my-service -f sarif -o results.sarif  # GitHub code-scanning format
pqc-scan ci ./my-service              # CI gate - exits 1 on critical findings
```

![Python](https://img.shields.io/badge/Python-3.11+-blue?style=flat-square)
![Tests](https://img.shields.io/badge/tests-45%20passed-brightgreen?style=flat-square)
![NIST](https://img.shields.io/badge/NIST%20PQC-FIPS%20203%2F204%2F205-orange?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

> **Part of the Quantum arc:**
> [Quantum Collapse](https://github.com/Pyhroff/quantum-collapse) (what breaks when RSA dies) →
> [Quantum OS](https://github.com/Pyhroff/qec-lab) (the machine that breaks it) →
> **pqc-scanner** (how to survive it)

---

## Why three buckets, not one

Most "quantum-safe" scanners flag everything cryptographic. That's wrong - and an expert reviewing your codebase will know it immediately. The threat model splits along physical lines:

| Bucket | Physics | Examples | Priority |
|--------|---------|----------|----------|
| **QUANTUM-BROKEN** | Shor's algorithm - polynomial-time break | RSA, ECDSA, ECDH, DH, DSA | Replace before a CRQC arrives |
| **CLASSICALLY BROKEN** | Already weak today, no quantum needed | MD5, SHA-1, DES, 3DES, RC4 | Replace now |
| **QUANTUM-WEAKENED** | Grover's algorithm - quadratic speedup, halves security level | AES-128 → 64-bit effective | Check key size, usually just upgrade to 256-bit |

**AES-256 and SHA-256 are NOT flagged.** Grover's algorithm halves their security level (256 → 128 bits effective), which remains acceptable under current NIST guidance. A scanner that flags AES-256 as "quantum-vulnerable" has confused Shor and Grover.

---

## NIST PQC Standards and current status

| Standard | Algorithm | Replaces |
|----------|-----------|---------|
| **FIPS 203** | ML-KEM (Kyber) | RSA / ECDH / DH - key encapsulation |
| **FIPS 204** | ML-DSA (Dilithium) | RSA-sign / ECDSA / DSA - digital signatures |
| **FIPS 205** | SLH-DSA (SPHINCS+) | Hash-based conservative fallback |
| FIPS 206 (in development) | FN-DSA (FALCON) | Compact lattice signatures; not yet a finalized FIPS standard |
| HQC | Code-based KEM selected for future standardization | Not a finalized FIPS standard |

**Crypto-agility basis (current as of October 2026).** NIST's *Considerations for Achieving Crypto Agility: Strategies and Practices*, CSWP 39 Update 1, became final on 29 June 2026. Treat migration as an inventory-and-lifecycle problem: identify algorithm use and protocol context, record evidence and uncertainty, prioritize replacement, and keep algorithm choice configurable rather than automatically rewriting cryptography. HAWK was withdrawn from NIST's additional-signature standardization process in July 2026; do not present it as an approved or finalized NIST standard. The finalized PQC standards remain FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA).

Reference implementation / prototyping library: [liboqs-python](https://github.com/open-quantum-safe/liboqs-python). OQS is a prototyping ecosystem; deployment choices should follow finalized standards and current vendor/library guidance.

---

## Quickstart

Install from source. The `pqc-scanner` package on PyPI is an unrelated project; this one's distribution name is `pyhroff-pqc-scanner`, and the command is `pqc-scan`.

```bash
git clone https://github.com/Pyhroff/pqc-scanner
cd pqc-scanner
pip install -e .

# scan a directory
pqc-scan scan ./my-project

# HTML report
pqc-scan scan ./my-project --format html --output report.html

# SARIF 2.1.0 for GitHub code scanning / downstream tooling
pqc-scan scan ./my-project --format sarif --output results.sarif

# CI/CD gate (exits 1 if critical findings)
pqc-scan ci ./my-project --fail-on critical --json
```

---

## CLI Reference

### `scan`

```
pqc-scan scan PATH [OPTIONS]

  --format        -f   text | json | html | sarif  [default: text]
  --output        -o   Write to file               [default: stdout]
  --min-severity       critical | warning | informational  [default: warning]
```

### `ci`

```
pqc-scan ci PATH [OPTIONS]

  --fail-on    critical | warning   [default: critical]
  --json       Machine-readable output

Exit codes:  0 = clean  ·  1 = findings at --fail-on level  ·  2 = error
```

---

## What gets detected

### Python (AST-based)

The Python detector tracks common import aliases and module paths structurally. The test suite covers representative aliases and renamed imports, but this is **not a guarantee of zero false positives or false negatives** across arbitrary Python programs.

| Library | Detected patterns |
|---------|------------------|
| `cryptography` | `from ...asymmetric import rsa/ec/dh/dsa/ed25519/x25519` |
| `pycryptodome` | `from Crypto.PublicKey import RSA/ECC/DSA/ElGamal` |
| `hashlib` | `hashlib.md5()`, `hashlib.sha1()`, `hashlib.new("md5", ...)`, direct/module aliases |
| `cryptography` | `cryptography.hazmat.primitives.hashes.MD5/SHA1` factories and imported module aliases |
| `pycryptodome` | `from Crypto.Hash import MD5/SHA1`, `Crypto.Hash.MD5.new(...)` / `SHA1.new(...)` through module aliases, `from Crypto.Cipher import DES/DES3/ARC4` |

### Non-Python (regex - JS/TS, Java/Kotlin, Go, Rust, and config files)

These matches are lexical heuristics: comments, strings, generated code, unusual formatting, or unsupported APIs can cause false positives or false negatives.

Rust rules cover selected `rsa`, `p256`/`k256`/`p384`, OpenSSL, and `ring` key/signature APIs, plus `md5`, `sha1`, DES, and RC4 crate spellings. They are line-oriented lexical heuristics and may match comments or strings; they do not establish reachability or runtime use.

RSA, ECDSA/ECDH, MD5, SHA-1, TLS 1.0/1.1, RC4, DES/3DES in `.js .ts .java .kt .go .rs .conf .cfg .yml .yaml`

---

## Project Structure

```
pqc-scanner/
├── pqcscanner/
│   ├── taxonomy.py          # Bucket + Severity enums, Finding dataclass
│   ├── scanner.py           # File walker, dispatches by extension
│   ├── cli.py               # Typer CLI (scan, ci)
│   ├── report.py            # text (Rich) · JSON · HTML · SARIF 2.1.0 output
│   └── detectors/
│       ├── python_ast.py    # AST-based Python detector
│       ├── generic.py       # Regex detector for non-Python files
│       └── rules.yaml       # Detection rules (JS, Java, Go, config)
└── tests/
    ├── test_detectors.py    # detector, alias, JSON and SARIF regression tests
    └── fixtures/
        ├── vulnerable_rsa.py
        ├── vulnerable_ecc.py
        ├── vulnerable_dh.py
        ├── vulnerable_pycryptodome.py
        ├── classically_broken.py
        └── clean_pqc.py     # AES-256 + SHA-256: MUST produce zero findings
```

---

## Detection limits and interpretation

This is a **static-analysis migration aid**, not a cryptographic verifier.

- A finding indicates that a supported rule matched source text or a Python AST pattern. It does not establish that the primitive is reachable, security-sensitive, or actually used at runtime.
- No finding does not establish that a project is quantum-safe. Dynamic imports, reflection, generated/native code, unsupported libraries, custom wrappers, obfuscation, and incomplete rules can evade detection.
- Non-Python rules are regex-based and may match comments, documentation, strings, or configuration that is not executed.
- Python AST analysis avoids many text-matching errors but does not perform whole-program data-flow, call-graph, or reachability analysis.
- Recommendations are migration guidance rather than drop-in replacements. Protocol role, interoperability, key management, performance, and deployment constraints still require engineering review.
- The scanner does not certify regulatory or standards compliance. SHA-224 is intentionally not classified as broken: NIST lists it in the SHA-2 family in FIPS 180-4, though algorithm choice should still match the required security strength and use case.
- NIST's finalized PQC standards are FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA). FALCON/FN-DSA remains in development, while NIST selected HQC for standardization as an additional KEM in 2025. Check current NIST publications before making migration or deployment decisions.

For this reason, the clean-file tests are **correctness regression tests for known inputs**, not a statistical claim of zero false positives in arbitrary codebases.

---

## Example output

```
Scanning ./my-service …

━━ QUANTUM-BROKEN (Shor's algorithm - replace before a CRQC arrives) (3 findings) ━━
 File                    Ln  Algorithm       Context
 auth/jwt.py             12  RSA             from cryptography.hazmat.primitives.asymmetric import rsa
 tls/handshake.py         8  ECC/ECDSA/ECDH  from cryptography.hazmat.primitives.asymmetric import ec
 crypto/keys.py          34  RSA (pycrypt.)  from Crypto.PublicKey import RSA

━━ CLASSICALLY BROKEN (weak today, independent of quantum) (2 findings) ━━
 File                    Ln  Algorithm  Context
 utils/hash.py           21  MD5        return hashlib.md5(data).hexdigest()
 legacy/checksum.py       7  SHA-1      hashlib.sha1(content).hexdigest()

Summary: 3 quantum-broken · 2 classically broken · 0 quantum-weakened
NIST PQC (Aug 2024): ML-KEM FIPS 203 · ML-DSA FIPS 204 · SLH-DSA FIPS 205
```

---

## References

- NIST IR 8413: *Status Report on the Third Round of the NIST PQC Standardization Process* (2022)
- FIPS 203, 204, 205 - *NIST Post-Quantum Cryptography Standards* (August 2024)
- Mosca, M. *Cybersecurity in an era with quantum computers: will we be ready?* (2018)
- Gidney & Ekerå. *How to factor 2048-bit RSA integers in 8 hours using 20 million noisy qubits.* Quantum (2021)

---

## Regression evaluation

CI validates both a vulnerable RSA fixture and a clean AES-256/SHA-256 fixture against the official OASIS SARIF 2.1.0 JSON Schema. It also runs `scripts/evaluate_fixture_corpus.py`, which emits a JSON report with fixture-level precision/recall/F1 and confusion counts for the curated labelled fixtures.

These metrics are **fixture-bucket presence metrics**, not line-level metrics and not estimates of production precision/recall. Expand the labelled corpus with representative real-world library usage and independently reviewed ground truth before making broader accuracy claims.


### Curated fixture results (CI)

Latest labelled fixture-corpus run: 8 fixtures; all expected bucket labels matched.

| Finding bucket | TP | FP | FN | TN | Fixture-level precision / recall / F1 |
|---|---:|---:|---:|---:|---:|
| Quantum-broken | 5 | 0 | 0 | 3 | 1.00 / 1.00 / 1.00 |
| Classically-broken | 1 | 0 | 0 | 7 | 1.00 / 1.00 / 1.00 |
| Quantum-weakened | 0 | 0 | 0 | 8 | N/A — no positive fixture |

The corpus includes RSA/ECC/DH, PyCryptodome, MD5/SHA-1, clean AES-256/SHA-256, and JWT RS256 versus HS256. These values describe only the current curated fixtures. They must not be presented as real-world accuracy until a larger, independently labelled corpus is evaluated.


## Static crypto inventory

Run `pqc-scan inventory ./src --output crypto-inventory.json` to inventory recognized Python crypto API observations. Each record includes source file/line, API, algorithm, context line, and a classification:

- `quantum_broken`: public-key algorithms affected by Shor's algorithm, including literal JWT RS/PS/ES/EdDSA choices.
- `classically_broken`: examples such as MD5, SHA-1, DES, and RC4.
- `parameter_context_required`: primitives such as AES or HMAC JWTs where key size, entropy, configuration, or deployment context matters.
- `not_flagged_by_current_taxonomy`: recognized hash APIs not classified as broken by this scanner.

This is a static, Python-only inventory. Dynamic algorithm names, indirect wrappers, key lengths, configuration, non-Python code, and runtime-loaded cryptography may be missed. A recognized API is an observation, not proof of a vulnerability or proof of safety.

## License

MIT - see [LICENSE](LICENSE).


### SARIF integration

The `sarif` format emits SARIF 2.1.0 with stable rule identifiers, source locations, severity levels, fingerprints, and finding properties:

```bash
pqc-scan scan ./my-project --format sarif --output results.sarif
```

Use the resulting file with GitHub code scanning or the companion bridge in [Quantum Collapse](https://github.com/Pyhroff/quantum-collapse), which keeps observed static findings separate from scenario assumptions. SARIF output is a reporting format; it does not by itself upload results to GitHub or certify a repository as quantum-safe.

## Architecture

```mermaid
flowchart LR
  A["Source Tree<br/>Python · JS/TS · Java · Go"] --> B["AST & Regex Analyzers<br/>RSA · ECC · DH · DSA"]
  B --> C["NIST PQC Mapping<br/>FIPS 203 (ML-KEM) · 204 (ML-DSA) · 205 (SLH-DSA)"]
  C --> D["Terminal · JSON · SARIF Output"]
```
