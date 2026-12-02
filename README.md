# AWS Cloud Security Lab

A hands-on cloud security project built on AWS, feeding CloudTrail logs into an existing on-prem Wazuh SIEM — part of a connected home-lab story (on-prem + cloud + VAPT) built alongside a Check Point CCSA R82 certification. See the companion repos: [wazuh-home-soc-lab](https://github.com/bharathg2004/wazuh-home-soc-lab) and [vapt-lab](https://github.com/bharathg2004/vapt-lab).

**All testing in this repo was performed against an AWS account I own and control, using disposable test resources (dummy data, throwaway IAM identities). No external systems were accessed or scanned.**

## What this demonstrates

- Building a small VPC (public/private subnet, IGW) and an EC2 instance with a security group locked to a single IP — and catching a real AWS console bug along the way (the "My IP" auto-fill used an IPv6 `/32` CIDR instead of the correct `/128`, a far broader range than intended; caught by inspecting the generated rule rather than trusting the UI)
- Writing two hand-built least-privilege IAM policies: `AppScopedAccess` is limited to specific resource ARNs, and `SecurityAuditorReadOnly` is read-only (it uses `Resource: "*"` for list/describe actions, which generally can't be scoped to one resource)
- Deliberately misconfiguring an S3 bucket to public and an IAM user to `AdministratorAccess`, then detecting both
- Discovering and working around a real account-level constraint: GuardDuty, Security Hub, **and** IAM Access Analyzer are all blocked by a Service Control Policy on this AWS account's Free Plan — pivoting the entire detection layer to CloudTrail → an existing Wazuh SIEM instead of AWS-native security services
- **Detection engineering**: two custom Wazuh rules for the AWS CloudTrail log source, verified against realistic synthetic events with `wazuh-logtest` before relying on live data
- Mapping alerts to [MITRE ATT&CK](https://attack.mitre.org/) techniques (T1530, T1098)
- Writing an incident report in the same detect → triage → contain → lessons-learned format as the on-prem lab

See [`docs/incident-report-s3-public-bucket.md`](docs/incident-report-s3-public-bucket.md) for the full writeup, and [`docs/architecture.md`](docs/architecture.md) for how AWS and the on-prem Wazuh stack are wired together.

## Dashboard

A custom dashboard built in OpenSearch Dashboards on the same Wazuh stack as the on-prem lab, filtered to AWS-sourced alerts (`rule.groups:"aws"`) — a data table breaking alerts down by rule and CloudTrail event name (including the custom level-12 public-bucket escalation), alongside a time-series chart showing when they fired:

![AWS CloudTrail alerts dashboard in Wazuh](docs/images/aws-dashboard.png)

## What's in this repo

| Path | What it is |
|---|---|
| `rules/local_rules.xml` | Custom Wazuh detection rules for the AWS CloudTrail log source — public-S3-bucket and over-permissive-IAM-grant escalation |
| `config/aws-s3-wodle.conf` | The Wazuh manager's AWS module (wodle) configuration block — account ID redacted |
| `docs/incident-report-s3-public-bucket.md` | One-page mock incident report for the S3-exposure finding |
| `docs/architecture.md` | Lab architecture and data flow |

## Lab setup (summary)

- **Cloud account:** AWS (2026 "Free Plan" signup model — credits-based, with a Service Control Policy blocking GuardDuty/Security Hub/Access Analyzer)
- **Compute/network:** custom VPC, one EC2 t3.micro instance, no NAT gateway (avoided deliberately — nothing needed outbound internet, and NAT gateways aren't free)
- **Log pipeline:** CloudTrail (management events) → S3 → Wazuh's native `aws-s3` module, polling every 5 minutes with a least-privilege IAM user scoped to one bucket
- **SIEM:** the same Wazuh v4.14.10 single-node Docker manager as [wazuh-home-soc-lab](https://github.com/bharathg2004/wazuh-home-soc-lab)

To reproduce: enable CloudTrail on an AWS account, create an IAM user with read-only access to the CloudTrail log bucket, add the `aws-s3` wodle block from `config/aws-s3-wodle.conf` to the manager's `ossec.conf` (with real credentials supplied via environment variables, not in the file), then copy `rules/local_rules.xml` into `etc/rules/` and restart the manager.

## Key findings (the useful part)

1. **A cloud account's billing model can restrict security tooling, not just IAM.** GuardDuty, Security Hub, and IAM Access Analyzer were all blocked by an account-level Service Control Policy on this account's Free Plan — discovered by actually trying to enable each one, not by reading docs. Designing the detection layer around CloudTrail + an existing SIEM instead turned out to be the stronger, more portable story.
2. **A generic "this happened" alert isn't the same as "this is the security-relevant case."** Wazuh's stock AWS ruleset logs every recognized CloudTrail event at a flat low severity; the actual detection-engineering work was writing the narrower rules that escalate specifically when a bucket policy grants public access or an IAM user gets `AdministratorAccess`.
3. **Verify against the real event's decoded field names before trusting a rule.** The parent AWS rules set `<options>no_full_log</options>`, which made plain-text `full_log` matching unreliable for child rules; switching to matching the decoded JSON fields directly (confirmed via `wazuh-logtest`) was the fix.
4. **Even a managed console UI can have a real bug.** AWS's EC2 launch wizard's "My IP" auto-fill used a `/32` CIDR for a detected IPv6 address — which allows roughly 2^96 addresses, not one host. Caught by reading the generated security group rule rather than assuming the UI did the right thing, and fixed by entering the correct `/128` manually.
5. **`wazuh-logtest` passing isn't proof a rule fires on live data.** The AWS module ingests each CloudTrail log file exactly once, so a rule added after an event's log file is already consumed never gets a second chance at that event. Confirmed by deliberately re-triggering the same misconfiguration to generate a fresh CloudTrail event and watching the custom rule fire for real — see the incident report for the full timeline.

## Certifications

- Check Point Certified Security Administrator (CCSA R82)

## Author

Bharath G — [github.com/bharathg2004](https://github.com/bharathg2004) — [linkedin.com/in/bharathg2004](https://linkedin.com/in/bharathg2004)
