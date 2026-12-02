# Lab Architecture

## Overview

```mermaid
flowchart LR
    subgraph AWS["AWS Account (Free Plan)"]
        V["VPC\n(public+private subnet, IGW)"]
        E["EC2 t3.micro\n(security-lab-web)"]
        S3B["S3 bucket\n(security-lab-app-data)"]
        CT["CloudTrail\n(management events)"]
        LOGS["S3 bucket\n(CloudTrail logs)"]
        V --> E
        CT --> LOGS
    end

    LOGS -- "aws-s3 wodle\n(read-only IAM user,\n5 min poll)" --> M["Wazuh Manager\n(analysisd)"]

    M -- "custom rules\n(rules/local_rules.xml)" --> M
    M --> I["Wazuh Indexer\n(OpenSearch)"]
    I --> D["Wazuh Dashboard\n(OpenSearch Dashboards)"]
```

GuardDuty and Security Hub are deliberately absent from this diagram: both are blocked on this account's Free Plan by a Service Control Policy ("Service unavailable — upgrade to paid plan"), and IAM Access Analyzer is blocked the same way ("a service control policy explicitly denies the action"). CloudTrail → Wazuh is therefore the account's only detection layer, not one option among several.

## Components

| Component | Role |
|---|---|
| **AWS CloudTrail** | Records management-event API calls (who did what, when) to an S3 bucket |
| **Wazuh `aws-s3` module** | Polls the CloudTrail S3 bucket every 5 minutes using a least-privilege IAM user (only `s3:ListBucket`/`s3:GetObject` on that one bucket) |
| **Wazuh Manager** | Decodes each CloudTrail record into structured JSON fields and matches them against the ruleset (stock AWS rules + the two custom ones below) |
| **Wazuh Indexer / Dashboard** | Same on-prem stack as the SSH/ufw lab — stores and visualizes the AWS-sourced alerts alongside the existing host-based ones |

## Why this isn't three separate AWS consoles

The original plan assumed GuardDuty + Security Hub as the cloud detection layer, with Wazuh as a separate on-prem SIEM. Once both were found to be blocked on this account, the project pivoted to routing *all* detection — cloud and on-prem — through the one Wazuh manager. That turned out to be the stronger story: one unified SIEM correlating a home-lab SSH brute-force attempt and an AWS S3 public-bucket exposure, rather than three disconnected consoles that never talk to each other.

## Security hardening applied

- IAM: a read-only `SecurityAuditorReadOnly` policy (`Resource: "*"` for list/describe actions, which generally can't be scoped) and a resource-scoped `AppScopedAccess` policy (specific ARNs only) were hand-written for Week 1, alongside the single `AdministratorAccess` admin user needed to manage the account day-to-day
- The IAM user feeding Wazuh (`wazuh-cloudtrail-reader`) can only read one specific S3 bucket — it cannot list or read anything else in the account, including the deliberately-public `security-lab-app-data` bucket
- No NAT gateway was created in the VPC (nothing in the private subnet needs outbound internet), avoiding its per-hour cost entirely rather than building it and remembering to tear it down later
- AWS credentials for the Wazuh integration are passed as container environment variables, not written into `ossec.conf` in plaintext

## Data flow for a detected event (example: S3 bucket made public)

1. A `PutBucketPolicy` API call is made against `security-lab-app-data`, granting `Principal: "*"`
2. CloudTrail records the event and delivers a log file to its S3 bucket (typically within 5–15 minutes)
3. The Wazuh manager's `aws-s3` wodle polls that bucket on its next 5-minute interval and pulls the new log file
4. Wazuh's JSON decoder parses the CloudTrail record into dynamic fields (`aws.eventName`, `aws.requestParameters...`, etc.)
5. The stock ruleset matches it as a generic CloudTrail event (rule 80202, level 3)
6. The custom rule `100050` matches the specific `Principal: "*"` field and escalates it to level 12
7. The alert is written to the indexer and becomes visible/searchable in the dashboard, alongside the on-prem SSH/ufw alerts from the first lab
