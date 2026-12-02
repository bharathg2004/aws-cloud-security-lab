# Incident Report: S3 Bucket Made Public (Simulated)

**Status:** Resolved (test/training exercise — deliberate misconfiguration in a disposable, owned AWS account)
**Severity:** Low (test environment, dummy data only) / would be **High** in production, since this is one of the most common real-world cloud breach causes
**Date:** 2026-12-01
**Analyst:** Bharath G

## 1. Summary

An S3 bucket (`security-lab-app-data`) was deliberately misconfigured to allow public read access — Block Public Access was turned off and a bucket policy was attached granting `s3:GetObject` to Principal `"*"`. CloudTrail recorded the `PutBucketPolicy` API call, which was shipped into an existing on-prem Wazuh manager via its native AWS module. Wazuh's stock ruleset detected the policy change immediately; a custom rule was then added to specifically flag the public-access case rather than every bucket policy change.

## 2. Detection

| Time (UTC) | Event | Wazuh Rule | Level | MITRE ATT&CK |
|---|---|---|---|---|
| 08:41:32 | `CreateBucket` — security-lab-app-data created (private by default) | 80202 — AWS CloudTrail generic event | 3 | — |
| 08:47:00 | `PutBucketPolicy` — policy added granting `s3:GetObject` to `Principal: "*"` | 80202 (stock) | 3 | — |
| 08:47:00 | Same event (first occurrence, before the custom rule existed) | 80202 (stock) | 3 | — |
| 12:42:32 | `PutBucketPolicy` re-applied to re-trigger a live test after the rule was deployed | **100050 (custom)** — public bucket policy | **12** | T1530 |

Wazuh's generic stock rule (80202) logs every CloudTrail event it recognizes, at a flat informational level — it doesn't distinguish a benign policy change from one that makes a bucket public. That gap is what the custom rule closes. Because the `aws-s3` module ingests each CloudTrail log file exactly once, the original triggering event (08:47:00) was already consumed before rule 100050 was written; the policy was deliberately re-applied afterward to generate a fresh event and confirm the rule fires on live data, not just in `wazuh-logtest`.

## 3. Triage

- **Resource:** `security-lab-app-data`, a disposable bucket created specifically for this test, containing no real data
- **Misconfiguration path:** Block Public Access (bucket setting) disabled, then a bucket policy added with `"Principal": "*"` and `"Action": "s3:GetObject"`
- **Attempted automated detection via AWS-native tooling (IAM Access Analyzer)** failed first: creating an analyzer returned `Access denied ... a service control policy explicitly denies the action` — this AWS account's Free Plan blocks Access Analyzer, GuardDuty, and Security Hub alike. CloudTrail → Wazuh was the only detection path actually available, which is why this project leans on it entirely rather than AWS's own security services.

## 4. Containment / Response

Since this was a controlled test:
- Remediated at the end of the lab: the public bucket policy was deleted and Block Public Access re-enabled, then the bucket itself was deleted. Note: after the live re-test (12:42 UTC) the bucket stayed public for several hours until this cleanup - in a real incident this would be fixed within minutes
- In a real incident, the response would also include: checking access logs for any requests that occurred while the bucket was public, and rotating/reviewing anything that may have been exposed

## 5. Detection Gap Closed (Custom Rule)

A custom rule (`rules/local_rules.xml`, ID `100050`) was added as a child of the stock rule 80202, firing only when the bucket policy's `Principal` field is exactly `"*"`. One subtlety: the stock parent rules (80200, 80202) set `<options>no_full_log</options>`, which initially looked like it would also strip the raw log text available for matching in child rules. Rather than rely on ambiguous `full_log` text matching, the rule matches the already-decoded JSON field directly (`aws.requestParameters.bucketPolicy.Statement.Principal`) — more precise, and unaffected by that option. Verified firing correctly with `wazuh-logtest` fed a realistic synthetic CloudTrail record matching the real event's structure, confirming `**Alert to be generated.**` before relying on live data.

A second custom rule (`100051`) was written the same way for the companion finding in this project (an IAM user granted `AdministratorAccess` directly) — see `docs/architecture.md` for how both fit together.

## 6. Lessons Learned

1. **A cloud account's "security services" can be restricted by its own billing model, not just IAM permissions.** This Free Plan AWS account blocked GuardDuty, Security Hub, and even IAM Access Analyzer via an account-level Service Control Policy — a constraint that only showed up by actually trying to enable each one, not by reading documentation. Designing the detection layer around CloudTrail + an existing SIEM rather than assuming AWS-native tooling would be available turned out to be the right call.
2. **A generic "this API call happened" alert is not the same as "this is the security-relevant case."** Wazuh's stock AWS ruleset is broad by design; the actual detection-engineering work is in writing the narrower rule that distinguishes a routine bucket policy update from one that grants public access.
3. **Always verify against the real event shape, not an assumption of it.** The first draft of rule 100050 used `<match>` against `full_log`; checking the actual decoded field names (`aws.requestParameters.bucketPolicy.Statement.Principal`) via `wazuh-logtest` before trusting the rule avoided shipping a rule that looked right but might not have matched real data.
4. **`wazuh-logtest` passing is not the same as "it fires on live data."** The AWS module ingests each CloudTrail log file exactly once — rules added *after* an event's log file was already consumed never get a second chance to evaluate it. The original misconfiguration event (08:47:00) only ever matched the stock rule 80202, since 100050 didn't exist yet when that file was pulled. Confirming rule 100050 actually worked required deliberately re-triggering the same action to generate a fresh event, not just trusting that a synthetic test passing meant the deployed rule would behave the same way on the next real occurrence.

## 7. MITRE ATT&CK Mapping

| Technique | ID | Observed as |
|---|---|---|
| Data from Cloud Storage Object | T1530 | The bucket policy change granting public `s3:GetObject` |
