# Changelog

## Unreleased

- Rename the distribution to `pyhroff-pqc-scanner`. `pqc-scanner` on PyPI is an unrelated project, so this package could never be published or installed under that name. The `pqcscanner` import and the `pqc-scan` command are unchanged.

## 2026-10-10

- Make generic detector configuration fail closed on unknown rule buckets rather than silently classifying them as classically broken.
- Add regression tests for invalid bucket names and valid bucket classification.
