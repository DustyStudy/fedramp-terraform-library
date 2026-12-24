# GovCloud live proof: organization stack

Deploys the organization-level modules into the low-cost **test** GovCloud
organization (`aws-us-gov`, `us-gov-west-1` only, FIPS endpoints) for a few
hours, proves each control works with `probe.py`, then tears it all down.

| Account | Profile (default) | What this stack puts there |
|---|---|---|
| management | `govcloud-mgmt-admin` | second org trail `ftlproof-org-trail` (CloudWatch Logs, 1-day retention, SNS), logging-monitoring, weak-tls-traffic-detector (schedule off), identity-center-access-auditor, stale-account-detector, trust-policy-auditor and a role for it to flag (`ftlproof-tpa-outside-org`, which trusts an AWS-owned account outside the organization, with no ExternalId and an explicit deny on everything), Security Hub (no standards, for the TLS detector's findings), the GuardDuty and Security Hub delegated-admin designations, org-governance and org-scp-boundary SCPs attached to the NonProd OU only, a capture SQS queue |
| security | `govcloud-security-admin` | guardduty-org (foundational only, every paid feature `DISABLED`, members `NONE`), config-conformance-pack with no pack (the AWS Config recorder the NIST standard needs), security-hub-org (NIST SP 800-53 Rev5 only, `LOCAL`), iam-password-policy, a capture SQS queue |
| dev | `govcloud-dev-admin` | `ftlproof-scp-probe`, a role the two NonProd SCPs do not exempt, and a KMS key tagged `fedramp:security = "true"` |

Real values go in `terraform.tfvars` (gitignored); copy
`terraform.tfvars.example`. State is local. Never commit state, plans,
`probe-inputs.json` or `terraform.tfvars`.

## Safety design

- **SCPs never touch the root.** `nonprod_ou_id` must be an `ou-` ID
  (validation), and the plan shows exactly two attachments, both to the
  NonProd OU. aws-org-guardrails owns the root's SCPs.
- **No lockout.** Every statement with a principal condition in both SCPs
  exempts `arn:<partition>:iam::*:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_AccountAdmin_*`
  and `arn:<partition>:iam::*:role/govcloud-org-deploy`, the same two
  principals the org's own root SCPs exempt (checked read-only on 2026-12-06). Statements with
  no exemption: `DenyRootUserActions` (root, including centralized-root
  `AssumeRoot` sessions, in dev), `DenyUnapprovedRegions` (GovCloud regions
  only, already enforced at the root), `DenyInsecureTransport` (non-TLS
  S3/SQS/DynamoDB calls).
- The `ftlproof-scp-probe` role can be assumed only from the management
  AccountAdmin role, and may call only `ec2:CreateInternetGateway` (probe
  uses `DryRun`), `config:DeleteConfigRule` on dev config rules (probe
  names a rule that does not exist) and `kms:UntagResource` on the tagged
  key. No root SCP denies these calls, so an
  SCP `AccessDenied` can only come from this stack's two SCPs. The probe
  counts a denial only if the error message says "service control policy",
  so an IAM or session failure cannot pass the check.

## Apply

Run from this directory as the AccountAdmin SSO roles.

```sh
export TF_PLUGIN_CACHE_DIR=<scratch>/tfcache
# 0. Confirm partition, accounts and region (expect aws-us-gov, us-gov-west-1).
for p in govcloud-mgmt-admin govcloud-security-admin govcloud-dev-admin; do
  aws sts get-caller-identity --profile $p --region us-gov-west-1 --query Arn --output text
done

terraform init
# 1-2. One plain apply. GuardDuty orders itself like Security Hub: the
#      module's detector, then the delegated-admin designation, then the
#      module's organization configuration (it gets the designation's ID
#      through delegated_admin_account_id).
terraform plan -out=proof.tfplan
terraform apply proof.tfplan
```

History: the first live apply (2026-12-06) predates `delegated_admin_account_id`
in guardduty-org. Designating first would turn GuardDuty on in security and
the module's detector would fail as already existing, and nothing made the
module's organization configuration wait for the designation, so it needed a
targeted step before the rest:

```sh
terraform plan -target=aws_guardduty_organization_admin_account.security -out=gd.tfplan
terraform apply gd.tfplan
terraform plan -out=proof.tfplan
terraform apply proof.tfplan
```

### Live proof of the one-apply GuardDuty order

Run on the applied stack, as the AccountAdmin roles (the org's
`ProtectThreatDetection` SCP blocks `DeleteDetector` for anyone else).
Destroy only the GuardDuty designation and the module, then rebuild them
with one untargeted apply. The targeted destroy also takes the capture
queue's subscription to the GuardDuty topic
(`aws_sns_topic_subscription.security_capture["guardduty"]`), which depends
on the module; the findings key enters its 7-day deletion window and the
apply creates a new one.

```sh
terraform plan -destroy \
  -target=aws_guardduty_organization_admin_account.security \
  -target=module.guardduty_org \
  -out=gd-destroy.tfplan
terraform apply gd-destroy.tfplan
# Expect: the plan creates the module's resources and the designation, no
# -target, and the apply succeeds in one run.
terraform plan -out=proof.tfplan
terraform apply proof.tfplan
```

Then rerun the probe below; the guardduty-org checks must pass again.

3. Apply `../member-auditors` (dev). It creates `ftlproof-stale-read`, the
   member role the stale-account detector here assumes (it trusts
   `ftlproof-stale-accounts-detector-role` by name, so either stack can go
   first, but the probe needs both).
4. Wait about 15 minutes so the trail delivers log files and CloudTrail
   events with `tlsDetails` reach the log group.

## Probe

```sh
terraform output -json probe > probe-inputs.json
python probe.py probe-inputs.json \
  --management-profile govcloud-mgmt-admin \
  --security-profile govcloud-security-admin \
  --dev-profile govcloud-dev-admin > govcloud-management-run.json
```

Takes up to about 17 minutes (60 s queue purge, then up to 15 minutes
waiting for SNS deliveries). Security Hub can take about two hours to
evaluate a new standard, so the NIST checks may need a later run. Before a
rerun, wait 15 minutes and until `cis-root-account-usage` is back to `OK`. Exit code 0 only if every check passed. Account
and org IDs in the output are replaced with placeholders. One failed check
never stops the others; each result has `passed` and `observed` evidence.

| Module | Checks |
|---|---|
| org-cloudtrail | trail is org-wide, multi-region, validated, KMS, logging, no delivery errors; both buckets block public access, versioned, deny non-TLS, trail bucket KMS + access logging; key is CMK with rotation; log group KMS, 1-day retention, receiving events; log files in the bucket; a log-file notification arrives through the KMS-encrypted topic |
| logging-monitoring | every CIS metric filter has an alarm on the topic; topic CMK rotates; a synthetic root-usage event in the log group raises `cis-root-account-usage` and the notification arrives |
| weak-tls-traffic-detector | Lambda traced, reads the trail's log group, KMS log group, schedule `DISABLED`; topic CMK; invoked: returns grades from GovCloud CloudTrail, at least one observation graded, FAIL/WARN imported into Security Hub |
| identity-center-access-auditor | invoked: audits every permission set; when it has findings, the report arrives on its topic |
| stale-account-detector | invoked: scans management and, through the member role, dev with no errors; the report arrives on its topic |
| trust-policy-auditor | invoked: audits management's trust policies with no errors; reports the role trusting an account outside the organization as HIGH; the report arrives on its topic |
| config-conformance-pack | the recorder in security is recording without errors |
| org-governance | perimeter SCP attached to the NonProd OU only, 4 statements, exemptions match, no AI opt-out/Backup policy; in dev the non-exempt probe role is denied `CreateInternetGateway` (DryRun) and the AccountAdmin role gets `DryRunOperation` |
| org-scp-boundary | boundary SCP attached to the NonProd OU only, exemptions match, GovCloud regions only; in dev the probe role is denied `DeleteConfigRule` and AccountAdmin gets `NoSuchConfigRuleException`; the probe role is denied `kms:UntagResource` on the tagged key and AccountAdmin is not; NonProd OU within the SCP quota |
| guardduty-org | security is the delegated admin; detector on, every feature `DISABLED`, members `NONE`; findings rule targets a CMK topic; a high-severity sample finding arrives on the topic (samples are archived afterwards) |
| security-hub-org | security is the delegated admin; hub on with only NIST SP 800-53 v5.0.0, `READY`, `LOCAL`, `AutoEnableStandards = NONE`; its control findings carry PASSED or FAILED |
| iam-password-policy | security account policy: length >= 15, reuse 24, no expiry (a login test is blocked by the org SCP on login profiles) |

## Destroy

Destroy order is built into the dependency graph: the GuardDuty
designation goes before the detector, and the Security Hub organization
configuration, then the designation, before both hubs. Destroy must run as
the AccountAdmin roles: the org's `ProtectThreatDetection` SCP blocks
`DeleteDetector`, `DisableSecurityHub` and `BatchDisableStandards` for
anyone else in security.

1. Destroy `../member-auditors` (any order relative to this stack works).
2. Stop the trail and the Config recorder in security so no new objects
   land, then empty the trail and Config buckets
   (`python ../empty_stack_buckets.py . govcloud-mgmt-admin govcloud-security-admin`,
   or the snippet below for the trail buckets only). All are versioned with no `force_destroy`, so destroy fails with
   `BucketNotEmpty` otherwise. **This permanently deletes every object
   version and needs the owner's go.**

   ```sh
   aws cloudtrail stop-logging --name "$(terraform output -json probe | python -c 'import json,sys;print(json.load(sys.stdin)["trail_arn"])')" \
     --profile govcloud-mgmt-admin --region us-gov-west-1
   python - <<'EOF'
   import json, os, subprocess, boto3
   os.environ["AWS_USE_FIPS_ENDPOINT"] = "true"
   cfg = json.loads(subprocess.check_output(["terraform", "output", "-json", "probe"]))
   s3 = boto3.Session(profile_name="govcloud-mgmt-admin", region_name="us-gov-west-1").resource("s3")
   for name in (cfg["trail_bucket"], cfg["trail_access_log_bucket"]):
       s3.Bucket(name).object_versions.delete()
   EOF
   ```

   Access logs can still land for a few minutes after the trail stops;
   rerun the snippet if destroy reports `BucketNotEmpty`.
3. Do not invoke any of the four Lambdas during or after destroy: a
   late invocation recreates its log group without KMS.
4. `terraform plan -destroy -out=destroy.tfplan && terraform apply destroy.tfplan`

### What Terraform cannot clean up

- **Every KMS key this stack creates** enters a **7-day**
  PendingDeletion window (`kms_key_deletion_window_in_days = 7` on each
  module); org-cloudtrail's `existing_kms_key_arn` could avoid one, but the
  proof is of the module's own key policy. Whether pending keys bill was
  not checked.
- The trail buckets' objects (step 2 above).
- Security Hub and GuardDuty keep no member accounts (auto-enable is
  `NONE` for GuardDuty; Security Hub `auto_enable` only touches accounts
  that join during the run). If an account joins the org during the run,
  disable Security Hub in it by hand.
- The stale-account detector ran `iam:GenerateCredentialReport` in
  management and dev; the report expires on its own.

## Cost

About **$0.05-$0.10 per hour**, plus AWS Config items in security (about
$0.003 each): a handful of CMKs at $1/month prorated (~$0.01/h),
~20 CloudWatch alarms (~$0.003/h), a second copy of management events in a
quiet org and its CloudWatch Logs ingestion (cents), and Lambda, SNS, SQS
within free tier. GuardDuty and Security Hub are new in both accounts, so
their 30-day trials apply; no paid GuardDuty protection is on. GovCloud
unit prices were not checked line by line.

## Notes

- GuardDuty: the GovCloud GuardDuty page (checked 2026-12-06) lists all six
  feature names used here as available in GovCloud; they are listed as
  `DISABLED` because GuardDuty turns some on by itself.
- The CIS alarm topic is `cis-benchmark-alarms` and the alarms are `cis-*`
  (fixed names in logging-monitoring): no second copy may exist in
  management.
- The S3 lifecycle expiry is 366 days, the module's minimum; it does not
  matter because the buckets are emptied at teardown.
