# Benchmarks — measured detection quality (v1.6.0)

TP=38 FP=15 FN=5 TN=22 (total 80 cases, tool v1.6.0)

| Scope | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| overall | 38 | 15 | 5 | 22 | 0.717 | 0.884 | 0.792 |
| checksum | 2 | 2 | 0 | 0 | 0.500 | 1.000 | 0.667 |
| entropy-context | 5 | 6 | 0 | 0 | 0.455 | 1.000 | 0.625 |
| exposure | 4 | 2 | 0 | 0 | 0.667 | 1.000 | 0.800 |
| generic-assignment | 4 | 0 | 0 | 5 | 1.000 | 1.000 | 1.000 |
| innocent-formats | 0 | 1 | 0 | 10 | 0.000 | n/a | n/a |
| jwt | 2 | 1 | 0 | 1 | 0.667 | 1.000 | 0.800 |
| known-miss | 1 | 0 | 5 | 0 | 1.000 | 0.167 | 0.286 |
| placeholders | 0 | 3 | 0 | 1 | 0.000 | n/a | n/a |
| vendor-format | 20 | 0 | 0 | 5 | 1.000 | 1.000 | 1.000 |

Overall accuracy is 0.750 (60/80). The expected pattern type was found
in 37/37 positive cases that name one.

## The confidence tier is where the quality story is

Raw precision (0.717) counts every downgraded "glance at this" finding
as a full false positive. Broken down by the unified confidence tier
(`confirmed` / `likely` / `needs-review`, see README), the 15 false
positives are 10 `needs-review`, 2 `likely` and 3 `confirmed`; the 38
true positives are 24 `confirmed`, 10 `likely` and 4 `needs-review`.

| Acting on | TP | FP | FN | TN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| confirmed-only | 24 | 3 | 19 | 34 | 0.889 | 0.558 |
| confirmed+likely | 34 | 5 | 9 | 32 | 0.872 | 0.791 |

So a consumer who only acts on `confirmed`+`likely` and treats
`needs-review` as a glance-only queue gets 0.872 precision at 0.791
recall on this corpus. The 3 `confirmed` false positives are all
vendor-shaped documentation placeholders (`FAKE`/`EXAMPLE` payloads):
format matching cannot distinguish them from issued credentials, and
`confirmed` means "format confirmed", never "verified live".

## What the errors actually are

False positives (15): two checksum-invalid GitHub-shaped fixtures, an
expired JWT, and five high-entropy values under innocent names
(`contentHash`, `publicKey`, `exampleToken`, `testFixture`,
`buildId`) — all reported downgraded at `needs-review` by design, not
suppressed. Two public API paths are reported as endpoint-mapping
`likely` findings. One neutral-named random ID and one unlabeled
base64 asset chunk trip the entropy detector at `needs-review`. Three
vendor-shaped placeholders are `confirmed` (above).

False negatives (5): a split/concatenated secret, an unquoted
`.env`-style generic assignment, a Stripe test secret (`sk_test_…`,
no pattern, and this payload did not clear the entropy threshold), a
short password below the generic entropy floor, and a
character-spaced secret in a comment. These are documented limits of
regex + quoted-string entropy scanning, not surprises.

One real false positive was found and fixed while building this
benchmark: Stripe publishable keys (`pk_live_`/`pk_test_`, public by
design) tripped the entropy detector. They are now excluded there and
in generic assignments, like SRI hashes.

## Methodology

- Cases live in [`benchmarks/cases.py`](benchmarks/cases.py): 80
  synthetic snippets (43 positive, 37 negative) across vendor formats,
  checksum valid/invalid, generic assignments, entropy + context
  (including misleading names), innocent high-entropy formats
  (UUID, hex hashes, SRI, etag, hashed filenames, data URIs),
  placeholders, exposure indicators, JWTs and known-miss shapes.
  Every value is invented: seeded payload generation or obvious
  `FAKE`/`EXAMPLE`/`SYNTHETIC` fragments. No real secret appears in
  the cases, the runner output or this file.
- Ground truth is "a real secret/exposure a human should act on", not
  "whatever the tool reports" — deliberate downgrade-don't-suppress
  choices count as false positives above, with their tier shown.
- A case is detected if the analyzer reports ≥1 finding for the
  snippet. Per-category precision/recall are only meaningful where a
  category has both classes; `innocent-formats` and `placeholders`
  are negative-only by design (recall n/a, precision 0 by
  construction), and `known-miss` is positive-only.
- Reproduce with `python3 benchmarks/run_benchmarks.py`
  (`--markdown` for these tables, `--json FILE` for per-case detail).
  A test asserts the headline numbers in this file match the runner,
  so they cannot silently go stale.

## Limits of this measurement — read before quoting the numbers

- **Synthetic, small, and authored by the tool's maintainer.** 80
  hand-written snippets cannot estimate precision/recall on real
  bundles, where minified code, framework constants and third-party
  SDKs produce false-positive shapes this corpus does not contain,
  and real secrets hide in shapes it does not either. Treat the
  numbers as a regression yardstick and a tier-calibration check, not
  as field accuracy.
- **One snippet per case.** Real files mix many values; overlap
  resolution, deduplication and occurrence counting across a bundle
  are covered by unit tests, not measured here.
- **Binary detection only.** Severity calibration, line accuracy and
  report quality are not scored; type match (37/37) is reported but
  a wrong-type detection would still count as TP.
- **No liveness.** Nothing here verifies a credential against a
  vendor; a checksum-valid, `confirmed` finding can still be a
  revoked or never-issued value.
- The corpus is intentionally adversarial to the tool (known-miss and
  placeholder categories exist to lose points). A corpus of only
  vendor formats would report 1.000/1.000 and mean almost nothing.
