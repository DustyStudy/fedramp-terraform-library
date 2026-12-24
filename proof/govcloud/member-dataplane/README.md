# GovCloud live proof: data plane (dev account)

The other dev stacks show that each control is configured. This one puts
real traffic, an image, a task and a server behind them in the test GovCloud
org's dev account (`aws-us-gov`, `us-gov-west-1` only, FIPS endpoints), and
`probe.py` checks what the controls do.

| Module (deployed by) | What the probe shows |
|---|---|
| `waf-hardened` (member-baseline) | An ordinary request passes. Cross-site scripting, a Log4j lookup, SQL injection and PowerShell injection are each blocked, and the WAF log names the rule group that did it. `Authorization` and `Cookie` values are redacted in the log. A flood trips the rate rule. |
| `weak-tls-traffic-detector` (here) | It reads real ALB connection logs and NLB access logs, and imports the P-256 handshakes into Security Hub as HIGH. |
| `incident-notifications` (member-baseline) | One of those live Security Hub findings reaches the incident topic's subscriber. |
| `ecr-hardened` (member-baseline) | A pushed image is scanned and its findings are reported. Pushing a different image to the same tag is refused. |
| `ecs-fargate-hardened` (member-baseline) | A Fargate task runs that image in a subnet with no internet path. An ECS Exec session is recorded in the encrypted log group. |
| `ssm-patching-hardened` (member-baseline) | The maintenance window patches a node that is months behind, and the node writes its output to the encrypted bucket. |

## Before you apply

- `member-baseline`, `member-network` and `member-auditors` must be applied.
  This stack finds what they created by name.
- The dev OU must allow load balancers.
- `cp terraform.tfvars.example terraform.tfvars` and set `dev_account_id`.
- `probe.py` needs boto3, the AWS CLI and its `session-manager-plugin`. It
  downloads `amazonlinux:2023.9.20251110.1` (about 50 MB) from
  `public.ecr.aws`, checks its digests and pushes it to the test repository.
  Docker is not needed.

## Apply, probe, destroy

Print the target first: partition `aws-us-gov`, account dev, region
`us-gov-west-1`.

```sh
terraform init
terraform plan -out=proof.tfplan
terraform apply proof.tfplan

terraform output -json probe > probe-inputs.json
python probe.py probe-inputs.json govcloud-dev-admin > govcloud-member-dataplane-run.json
```

The probe takes 15 to 40 minutes. Load balancer logs arrive every 5 minutes
and the maintenance window opens every 15. If you rerun it, wait 5 minutes
first, or the rate rule may still be blocking the client.

Destroy this stack before the others:

```sh
terraform plan -destroy -out=destroy.tfplan
terraform apply destroy.tfplan
```

Then delete the image (`aws ecr batch-delete-image --repository-name
ftlgov-ecr --image-ids imageTag=v1`), or destroying `member-baseline` fails.
Container Insights leaves the log group
`/aws/ecs/containerinsights/ftlgov-cluster/performance` behind.

## Not shown

- **WAF IP reputation rule.** It fires only for addresses on AWS's list, so
  it cannot be triggered on demand.
- **The four Windows CVE rules.** `member-baseline` shows they are set to
  block. No exploit for them is sent.

## Fixtures

The client Lambda does not verify the load balancer's certificate, because
the certificate is self-signed and nothing secret is sent. It offers TLS 1.2
on P-256 on purpose, so the detector has something to report. Do not copy
either setting.

## Cost

Roughly $0.10 an hour, estimated from commercial prices and not checked
against the GovCloud price list: two load balancers, one `t3.small`, one
small Fargate task for a few minutes, and one KMS key.
