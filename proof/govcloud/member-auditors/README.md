# GovCloud live proof: member-account auditors

Deploys three detective modules into the test GovCloud org's dev account
(`aws-us-gov`, `us-gov-west-1` only, FIPS endpoints) for a few hours, with
fixtures they should report:

| Module | What the probe shows |
|---|---|
| `rds-access-auditor` | The Lambda audits RDS and IAM in dev with no errors. It flags the weak database in `../member-network` for IAM authentication, its static password and optional TLS, reports nothing on the hardened one, and its report reaches the capture queue. |
| `trust-policy-auditor` | The Lambda flags `ftlgov-tpa-oidc-no-conditions`, a role trusting the proof EKS cluster's OIDC issuer with no `aud` or `sub` condition, and its report reaches the capture queue. `ftlgov-tpa-cross-account` trusts log_archive, which is in the organization, so it must not be flagged. The report must say that trust outside the organization was not checked (see Notes). |
| `secret-access-burst-detector` | An actor role makes 10 denied calls and reads `ftlgov-burst-probe` 3 times. Within about 25 minutes the Lambda, querying a single-region trail's log group, reports the actor, and the finding reaches the capture queue. |
| `stale-account-detector` (member role only) | `ftlproof-stale-read` exists, trusts only the management detector role (`ftlproof-stale-accounts-detector-role`), and can only read IAM. The management stack's probe exercises it. |

It also reads back each module's settings: Lambda in `aws-us-gov` with
`AWS_USE_FIPS_ENDPOINT=true`, a CMK for its variables and a DLQ, and the SNS
topic on a rotating customer managed key.

## Prerequisites

- Profile `govcloud-dev-admin` (AccountAdmin, exempt from every org SCP).
- `../member-network` applied: its EKS issuer and databases are used here.
- `cp terraform.tfvars.example terraform.tfvars` and fill in the IDs.

## Apply, probe, destroy

Print the target first: partition `aws-us-gov`, account dev, region `us-gov-west-1`.

```sh
export TF_PLUGIN_CACHE_DIR=<cache dir>
terraform init
terraform plan -out=proof.tfplan
terraform apply proof.tfplan

terraform output -json probe > probe-inputs.json
python probe.py probe-inputs.json govcloud-dev-admin > govcloud-member-auditors-run.json   # about 30 minutes

terraform destroy
```

Run the probe soon after apply: the burst detector looks back 60 minutes
and the trail only starts logging at apply. The stale-account check in the
management stack needs this stack applied; the two can go in either order.

## Teardown Terraform cannot do

- The four KMS keys go to pending deletion for 7 days (the trail key and
  the three module keys, via `kms_key_deletion_window_in_days`). No charge while
  pending; cancel and re-enable a key if a rerun needs it sooner.
- Destroy this stack after (or with) the management stack. Otherwise the
  stale-account detector reports dev as not readable on its next run.
- Nothing else lingers: the secret has a 0-day recovery window, the trail
  bucket has `force_destroy`, and every log group is in the state.

## Cost

About $0.02 an hour: four KMS keys ($1 a month each, prorated), one secret
($0.40 a month), the second trail's management events and their CloudWatch
Logs ingestion (a few MB), a few Lambda runs and Logs Insights queries. No
NAT, LB, VPC endpoints or DB.

## Notes

- The trust-policy auditor reports trust in another account only when the
  account is outside the organization, and only when it can call
  `organizations:ListAccounts`. Dev cannot (AccessDenied, checked
  2026-12-06), so the auditor turns that check off and says so in its
  report. `../management` runs the module where it can list accounts, with a
  role that trusts an account outside the organization, and it is flagged.
- GovCloud IAM rejected a made-up OIDC issuer (`.invalid`) with
  `InvalidInput`, so the fixture uses the issuer of the member-network
  stack's EKS cluster (apply that stack first). Only the account admin can
  mint tokens from that cluster.
