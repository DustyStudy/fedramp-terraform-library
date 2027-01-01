---
name: verify
description: Check a change to the FedRAMP modules the way a caller would, by planning the changed module offline with a compliant input that is accepted and a non-compliant one that is refused, in both AWS partitions, and by running a changed auditor on sample data. Use after changing anything under modules/, moderate/, high/ or examples/, before opening a PR.
---

# Verify a change

Run the part that changed and show the real output and exit codes. Every guard needs both sides: an input it accepts and an input it refuses.

Run from the repo root, on Linux or in Git Bash. Use `python3` where `python` is missing. Verifying never runs `terraform apply` or `destroy`, and never needs AWS credentials. The tests plan with dummy ones, so hide yours first:

```bash
unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
```

## The module's own tests

Work in a copy, so `.terraform` and lock files stay out of the repo. Put the module you changed in `m`.

```bash
t=$(mktemp -d); cp -r modules "$t/"; m="$t/modules/org-scp-boundary"
terraform -chdir="$m" init -backend=false -input=false >/dev/null; echo "exit $?"   # exit 0
terraform -chdir="$m" validate -no-color; echo "exit $?"                            # exit 0
terraform -chdir="$m" test -no-color; echo "exit $?"                                # 0 failed, exit 0
```

"0 passed" also exits 0, so read the count. For a changed root under `moderate/`, `high/` or `examples/`, copy all four folders, because the roots call the modules by relative path.

## As a caller, with your own input

```bash
mkdir -p "$t/caller/tests"
cat > "$t/caller/main.tf" <<'EOF'
variable "region" { type = string }
variable "approved_regions" { type = list(string) }
provider "aws" {
  region                      = var.region
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}
data "aws_partition" "current" {}
module "scp" {
  source                = "../modules/org-scp-boundary"
  approved_regions      = var.approved_regions
  exempt_principal_arns = ["arn:${data.aws_partition.current.partition}:iam::*:role/terraform-deployer"]
}
EOF
echo 'run "caller" { command = plan }' > "$t/caller/tests/caller.tftest.hcl"
terraform -chdir="$t/caller" init -backend=false -input=false >/dev/null; echo "exit $?"   # exit 0
try() { terraform -chdir="$t/caller" test -no-color -verbose -var "region=$1" -var "approved_regions=[\"$2\"]"; echo "exit $?"; }
try us-east-1 us-east-1                              # accepted, exit 0
try us-gov-west-1 us-gov-west-1 | tee "$t/gov.txt"   # accepted, exit 0
try us-gov-west-1 us-east-1                          # refused, "belong to the provider's partition", exit 1
grep -c 'arn:aws:' "$t/gov.txt"                      # 0: the GovCloud plan holds no commercial ARN
```

`-verbose` prints the planned policy. Read the statement you changed: does it allow or deny what the control needs, and nothing wider? Then read the source for a hardcoded partition:

```bash
grep -rn 'arn:aws:' modules moderate high examples --include='*.tf'   # no output
```

If the module calls a data source that needs AWS, such as the caller identity, copy the `override_data` blocks from its own test file into `caller.tftest.hcl`, with targets like `module.scp.data.aws_caller_identity.current`.

## Auditor and detector Lambdas (`modules/*/lambda/`)

Needs `boto3`; skip the install if it is there. On Windows add `--no-deps`, because the lock is built for Linux. Use a virtual environment.

```bash
python -c 'import boto3' || python -m pip install --require-hashes -r requirements-dev.txt
audit() { AWS_DEFAULT_REGION=us-east-1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=modules/trust-policy-auditor/lambda python - "$@" <<'EOF'
import sys
import audit_trust_policies as fn
partition, sub = sys.argv[1:]
gh, account = "token.actions.githubusercontent.com", "111111111111"
trust = {"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
         "Principal": {"Federated": f"arn:{partition}:iam::{account}:oidc-provider/{gh}"},
         "Condition": {"StringEquals": {f"{gh}:aud": "sts.amazonaws.com"}, "StringLike": {f"{gh}:sub": sub}}}
role = {"Arn": f"arn:{partition}:iam::{account}:role/r", "AssumeRolePolicyDocument": {"Statement": [trust]}}
findings = fn.check_role_trust(role, account, fn.Context([account]))
print(len(findings), "finding(s)", *(f"{f['severity']}: {f['detail']}" for f in findings))
EOF
}
for p in aws aws-us-gov; do
  audit $p 'repo:acme@1/app@2:environment:production'   # 0 finding(s)
  audit $p 'repo:acme/*'                                # 1 finding(s) HIGH, matches every repository of acme
done
```

The Lambdas create boto3 clients on import but call nothing. Call the changed check function, not `lambda_handler`, unless you replace its clients with mocks as `tests/python/` does.

## What this does not cover

- **Every module and root on the oldest and newest Terraform:** the `Terraform Module Tests` job in `ci.yml`.
- **The SQL role audit:** the `SQL role audit (PostgreSQL 16)` job.
- **What AWS does with the plan:** the manual proof runs in `proof/` and `docs/LIVE-PROOF.md`. They deploy real resources and are never part of verifying.

## Report

Finish with `bash scripts/check.sh` (needs the dev requirements and `terraform-docs`; silent on success). Give the commands with their real output and exit codes, and name everything you did not run.
