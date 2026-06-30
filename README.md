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
    - A way to avoid this false positive is to filter text have sequential characters