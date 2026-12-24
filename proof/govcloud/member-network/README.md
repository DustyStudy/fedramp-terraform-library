# GovCloud live proof: member network stack

Deploys four modules into the dev account of the TEST GovCloud org
(`aws-us-gov`, `us-gov-west-1` only, FIPS endpoints) for a short run, then
`probe.py` shows each control is in force:

| Module | What this stack sets |
|---|---|
| `network-perimeter-vpc` | 2 AZs, no internet gateway, no NAT, no public subnets, flow logs (1-day retention), DNS Firewall on with mutation protection off |
| `fips-vpc-endpoints` | Module GovCloud defaults (4 `-fips` + 11 standard interface endpoints, S3 gateway, ECR FIPS private zone) in ONE subnet |
| `eks-hardened` | Control plane only, private endpoint, no node groups, 1-day log retention |
| `rds-postgres-hardened` | `db.t4g.micro` (smallest class orderable for PostgreSQL 16.13 with gp3, Multi-AZ, PI and IAM auth, checked 2026-12-06), 20 GB, 1-day log retention |

The stack also creates `ftlgov-weak`, a deliberately weak PostgreSQL
database for `rds-access-auditor` to flag in `../member-auditors`: static
password, no IAM authentication, TLS optional. Its security group has no
rules, so nothing can connect. Never copy it.

These modules own no SNS topics, so there is no capture queue.

The stack also deploys `ftlgov-net-probe`, a stdlib Python 3.12 Lambda in
the first app subnet with its own security group (egress tcp 5432 and 22 to
the VPC CIDR only, no ingress), a role scoped to its ENIs and its own log
group (`/aws/lambda/ftlgov-net-probe`, 1-day retention). `probe.py` invokes
it to test the database path from inside the VPC: TCP 5432 connects and a
PostgreSQL SSLRequest negotiates TLS 1.2+, a plain startup message is
refused by the server (`rds.force_ssl`), and TCP 22 is blocked by the
database NACL. It never sends a password. That traffic is also what gives
the flow-log check ACCEPT and REJECT records in an otherwise idle VPC.

## Before apply

1. The dev OU must allow VPC endpoints. In the test organization the
   Workloads OU's cost guard does.
2. Use the `govcloud-dev-admin` profile (the AccountAdmin SSO role every org
   SCP exempts).
3. `cp terraform.tfvars.example terraform.tfvars` and set `dev_account_id`.

## Apply, probe, destroy

```sh
export TF_PLUGIN_CACHE_DIR=...   # optional
terraform init
terraform plan -out=proof.tfplan   # expect: Plan: 67 to add, 0 to change, 0 to destroy.
terraform apply proof.tfplan       # about 25-35 min (EKS and Multi-AZ RDS)

# Wait ~10 min after apply so flow-log records arrive.
terraform output -json probe > probe-inputs.json
python probe.py probe-inputs.json --dev-profile govcloud-dev-admin > govcloud-member-network-run.json
```

`probe.py` exits 1 if any check fails; every check runs regardless.

### Teardown steps Terraform cannot do

1. Turn off RDS deletion protection (hardcoded on in the module):
   ```sh
   aws rds modify-db-instance --db-instance-identifier ftlgov-postgres \
     --no-deletion-protection --apply-immediately \
     --region us-gov-west-1 --profile govcloud-dev-admin
   ```
2. `terraform destroy` (no `-auto-approve`). EKS and RDS deletes take
   10-25 min each.
3. Delete the final snapshot the module always takes (billed until deleted):
   ```sh
   aws rds delete-db-snapshot --db-snapshot-identifier ftlgov-postgres-final-snapshot \
     --region us-gov-west-1 --profile govcloud-dev-admin
   ```
4. Left behind on purpose: three CMKs pending deletion for 7 days
   (`kms_key_deletion_window_in_days = 7`; no charge while pending), the
   `AWSServiceRoleForAmazonEKS` and RDS service-linked roles (free), and the
   account-wide `RDSOSMetrics` log group that RDS Enhanced Monitoring
   creates (no CMK, not managed by Terraform; delete it if nothing else in
   the account uses Enhanced Monitoring).

Before a rerun, check nothing from the last run lingers: the log groups
`/aws/vpc-flow-logs/ftlgov`, `/aws/eks/ftlgov-eks/cluster`,
`/aws/rds/instance/ftlgov-postgres/*`, `/aws/lambda/ftlgov-net-probe`, the IAM roles `ftlgov-*`, the
snapshot above and the RDS parameter/subnet groups. EKS can recreate
`/aws/eks/ftlgov-eks/cluster` (without a CMK) when it flushes buffered logs
after Terraform deleted it; a few minutes after teardown, run
`aws logs describe-log-groups --log-group-name-prefix /aws/eks/ftlgov-eks`
and delete the group if it is back, or the next apply fails with
`ResourceAlreadyExistsException`.

## Cost

About $0.40/hour while up (GovCloud rates assumed close to commercial, not
checked against the price list):

- 15 interface endpoints x 1 AZ: ~$0.18/h
- The weak `db.t4g.micro`, single AZ: ~$0.02/h
- EKS control plane: $0.10/h
- RDS `db.t4g.micro` Multi-AZ + 20 GB gp3: ~$0.05/h; Performance Insights
  retention is fixed at 731 days (paid tier) in the module
- 3 CMKs, DNS Firewall, flow-log and control-plane log ingestion: a few
  cents per hour

Destroy promptly: left up, this stack costs about $250/month.

## Probe checks

- network-perimeter-vpc: no IGW/NAT/default route; flow log ACTIVE with
  delivery SUCCESS for ALL traffic; flow log group on a rotating CMK; from
  the probe Lambda, TCP 5432 + TLS 1.2+ to the database, a plain startup
  refused, TCP 22 blocked; an ACCEPT record on 5432 and a REJECT record on
  22 from the Lambda or DB ENIs (polled up to 12 min); the database NACL
  covers both database subnets and holds exactly the app-CIDR allow rules
  (DB port in, 1024-65535 out); DNS Firewall association COMPLETE with a
  BLOCK rule.
- fips-vpc-endpoints: every endpoint `available`, private DNS on, the exact
  `com.amazonaws.us-gov-west-1.<name>` service (proves the `-fips` names),
  the service's private DNS name, read back with
  `describe-vpc-endpoint-services` (for example
  `kms-fips.us-gov-west-1.amazonaws.com`), present in the endpoint's
  `DnsEntries` (the `vpce-*` names do not count), in the one subnet with the
  module SG; S3 gateway available; SG has only tcp 443 from exactly the VPC
  CIDR and no egress. Resolving those names inside the VPC is not testable
  from outside, so the private DNS entry stands in for it here;
  `../member-dataplane` runs a Fargate task that depends on them.
- eks-hardened: endpoint private only; the API hostname resolves only to
  private addresses from outside; secrets encrypted with a rotating CMK; all
  5 log types on; log group on a rotating CMK; API access mode and STANDARD
  support.
- rds-postgres-hardened: storage on a rotating CMK; Multi-AZ, not public,
  deletion protection, IAM auth, Performance Insights, log exports;
  Performance Insights on the same CMK; effective `rds.force_ssl=1` (any
  source; it is the PG16 default) and user-set connection logging, in sync; managed master secret on the CMK; database subnets of
  this VPC; both log groups on a rotating CMK.
