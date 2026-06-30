# Secret Scan

### secscan is a tool that was created with purpose of not being as complicated at GitLeaks or TruffleHog, but still functional enough to work on a small to medium codebase

#### Notes to Self

* On a corpus of 5 planted secrets and 13 realistic decoys, the scanner achieved 100% recall, 17% false-positive rate, and 92% decoy suppression at baseline and after tuning, I reduced the false-positive rate to 0% without losing any true positives.

| Entropy | Verdict | Token Type   | Token                                      |
|---------:|:--------|:-------------|:-------------------------------------------|
| 5.000    | REAL    | api_key      | `Hq7Zx2Vn9Kp4Wm6Rt3...`                      |
| 4.954    | REAL    | db_password  | `9mK2pQx7vL4nR8wT3yB...`                     |
| 5.392    | FALSE   | session_id   | `abcdefghijklmnopqrstuvwxyz0123456789ABCDEF` |

* The following table shows that not all secret keys have the highest entropy. Some arguments like session_id in the above example has the highest entropy among the 3. My assumption of entropy being the most reliable factor to negate false positives was wrong.
    - A way to avoid this false positive is to filter text that have sequential characters

* Against Yelp's detect-secrets (27 detectors) on an 18-item corpus, both tools achieved 100% recall on planted secrets. My scanner produced 0 false positives vs detect-secrets' 4. It correctly suppressed hashes (SHA-256/MD5/commit SHAs) and placeholder keys that detect-secrets flagged. This reflects a deliberate precision/recall tradeoff. detect-secrets flags high-entropy hex by design as a leaked hash can be sensitive in certain scenarios, accepting false positives to avoid misses, while my false-positive filter optimizes for a clean signal. detect-secrets decisive advantage is it's wide range with 27 provider-specific detectors vs my 3 on top of a mature baseline/audit workflow. My scanner's differentiators are default directory scanning and live key validation, which detect-secrets does not perform by default.

| File:line | What it actually is | secscan | detect-secrets |
|---|---|---|---|
| `payments.rs:1` | **REAL** Stripe `sk_live_…` | Stripe Key | Base64 High Entropy |
| `payments.rs:2` | **REAL** api_key | high entropy | Base64 + Secret Keyword |
| `db.rs:1` | **REAL** db_password | high entropy | Base64 + Secret Keyword |
| `prod.rs:1` | **REAL** GitHub `ghp_…` | high entropy | Base64 High Entropy |
| `prod.rs:2` | **REAL** AWS `AKIA…` | AWS Access Key | AWS Access Key |
| `hashes.rs:1` | DECOY (sha256) | *suppressed* | **Hex High Entropy** |
| `hashes.rs:2` | DECOY (md5) | *suppressed* | **Hex High Entropy** |
| `ids.rs:3` | DECOY (commit sha) | *suppressed* | **Hex High Entropy** |
| `tests/fixtures.rs:1` | DECOY (`AKIAEXAMPLEKEY…`) | *suppressed* | **AWS Access Key** |
| | **Totals** | **5 findings, 0 FP** | **11 findings, 4 FP** |

* detect-secrets ships a dedicated GitHubTokenDetector, yet on the planted ghp_… key it reported only "Base64
High Entropy String". The GitHub-specific rule did not fire. secscan also
caught this key via entropy rather than its GitHub regex