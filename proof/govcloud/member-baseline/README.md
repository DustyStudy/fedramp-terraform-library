# GovCloud live proof: member baseline (dev account)

Deploys the per-account modules into the dev account of a low-cost TEST
GovCloud organization (`aws-us-gov`, `us-gov-west-1` only, FIPS endpoints)
for a few hours, then `probe.py` asks AWS whether each control is in force.

| Module | What is deployed | Notes |
| --- | --- | --- |
| account-baseline | Account S3 public access block, EBS encryption by default with a CMK, password policy, default SG closed, backup vault and role | Both key windows set to 7 days. No Vault Lock. The vault policy denies recovery-point changes to everyone but the account admin. |
| iam-access-control | ACCOUNT external-access analyzer, require-mfa group, developer boundary, root-usage rule, topic and CMK | `enable_unused_access_analyzer = false` (it is paid). The first apply created it; the next plan shows the moved block (`unused_access` to `unused_access[0]`) and its destroy, and the probe checks it is gone. |
| incident-notifications | GuardDuty and Security Hub rules, incident topic and CMK | GuardDuty and Security Hub are off in dev. |
| ecr-hardened | One repository (`ftlgov-ecr`) and CMK | `../member-dataplane` pushes the image. |
| ecs-fargate-hardened | Cluster `ftlgov-cluster`, ECS Exec log group and CMK | `../member-dataplane` runs the task. Log retention 1 day. |
| waf-hardened | REGIONAL web ACL `ftlgov-fedramp-waf-acl`, logging and CMK | Windows rule set `Version_2.9` with the four CVE rules set to block, and a rate limit of 100. `../member-dataplane` attaches it to a load balancer. Log retention 1 day. |
| ssm-patching-hardened | AL2023 baseline, patch group, maintenance window and task, patch-log buckets and CMK | Maintenance window every 15 minutes. `../member-dataplane` adds the instance. |
| config-conformance-pack | Recorder (DAILY, excludes `AWS::Config::ResourceCompliance`), delivery channel, buckets, CMK, a three-rule pack | Rules check account-baseline's settings. |

`probe.tf` adds one SQS capture queue (SSE-SQS) subscribed to both SNS
topics (incident and root-usage), and two roles: one with the developer
boundary and one the backup vault does not exempt. The probe assumes them to
see what is denied.

## Before you apply

- Use the `govcloud-dev-admin` profile (AWSReservedSSO_AccountAdmin_*). The
  org SCPs exempt it from ProtectAccountPublicAccessBlock,
  ProtectEbsDefaultEncryption, ProtectAuditLogging (Config) and
  ProtectThreatDetection (DeleteAnalyzer), which apply and destroy need.
- `cp terraform.tfvars.example terraform.tfvars` and set `dev_account_id`.

## Apply, probe, destroy

```sh
export TF_PLUGIN_CACHE_DIR=...   # optional
aws sts get-caller-identity --profile govcloud-dev-admin --region us-gov-west-1   # partition aws-us-gov, account, region
terraform init
terraform plan -out=proof.tfplan
terraform apply proof.tfplan

terraform output -json probe > probe-inputs.json
python probe.py probe-inputs.json govcloud-dev-admin > govcloud-member-baseline-run.json
```

The probe takes 3 to 12 minutes: it waits up to 10 minutes for the
conformance pack's rules to report after starting their evaluation, and
up to 2 minutes for the SNS test messages. It exits 1 if any check fails.

Teardown (in order):

```sh
# 0. Destroy ../member-dataplane and delete the image it pushed.
# 1. Stop the Config recorder so it stops writing to its bucket.
aws configservice stop-configuration-recorder --configuration-recorder-name default \
  --region us-gov-west-1 --profile govcloud-dev-admin
# 2. Empty the versioned buckets (all versions and delete markers).
#    Config:  aws-config-<account>-us-gov-west-1 and its access-log bucket
#    SSM:     ftlgov-fedramp-ssm-patch-logs-<account> and
#             ftlgov-fedramp-ssm-patch-access-logs-<account>
#    The access-log buckets (and the Config bucket, if Config delivered a
#    snapshot before step 1 took effect) can receive objects until destroy
#    removes their source, so empty them again if destroy reports
#    BucketNotEmpty and rerun it.
# 3. Destroy.
terraform destroy
```

## Teardown steps Terraform cannot do

- **KMS keys.** Destroy schedules deletion; all nine wait 7 days (the
  account-baseline window inputs and `kms_key_deletion_window_in_days` on
  the other seven modules).
- **Default VPC and default security group.** Destroy only drops them from
  state. The default SG keeps no rules, which is the safer state.
- **AWSServiceRoleForECS** and any service-linked roles AWS creates stay
  after destroy. They are free.
- **Account controls.** Destroy deletes the account public access block and
  the password policy, and turns off EBS encryption by default. If the
  govcloud-org repo should own these in dev, remove them from state
  (`terraform state rm`) before destroy instead.
- **Unused-access analyzer charge** (first apply only, before the opt-out)
  is per analyzed role and user per month and is not refunded when the
  analyzer is deleted.

## Cost

About $0.03 per hour while applied, plus one-time charges:

- 9 KMS CMKs at $1/month each, prorated: about $0.012/hour. If pending
  deletion keys bill, up to $9 over the windows (not verified).
- WAF web ACL $5/month plus 6 rules at $1/month: about $0.015/hour.
  Request charges for the probe's few hundred requests are negligible.
- Config: one-time configuration items for the account's existing
  resources at about $0.003 each (a few hundred resources, under $1), plus
  3 rules evaluated a few times (pennies). DAILY recording keeps later
  items low.
- Unused-access analyzer (first apply only; now opted out): about $0.20 per
  role or user per month, charged when analysis starts. Dev had 11 roles and 0 users on 2026-12-06; with the
  roles this stack adds, about $3.
- SNS, SQS, EventBridge, ECR, ECS (empty cluster), SSM, IAM, S3, the empty
  backup vault and the 1-day log groups: about $0.

A 4-hour run is roughly $4 to $5, most of it the analyzer.
