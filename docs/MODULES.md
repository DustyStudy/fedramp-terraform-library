# Module catalog

25 shared modules under `modules/` and three components under `moderate/`.
Each module's README lists its inputs, outputs and caveats. For the controls
each one maps to, see [control-mapping.md](control-mapping.md); for the same
information by control ID, see
[NIST-800-53-REV5-MATRIX.md](NIST-800-53-REV5-MATRIX.md).

| Module | What it does |
|---|---|
| [`org-cloudtrail`](../modules/org-cloudtrail/README.md) | Organization-wide CloudTrail, KMS-encrypted, with a dedicated access-log bucket |
| [`config-conformance-pack`](../modules/config-conformance-pack/README.md) | AWS Config recorder + encrypted delivery channel, optional FedRAMP Moderate conformance pack |
| [`guardduty-org`](../modules/guardduty-org/README.md) | GuardDuty with organization auto-enrollment, findings routed to SNS |
| [`security-hub-org`](../modules/security-hub-org/README.md) | Security Hub with default standards + organization auto-enrollment |
| [`iam-password-policy`](../modules/iam-password-policy/README.md) | Account-wide IAM password policy |
| [`identity-center-access-auditor`](../modules/identity-center-access-auditor/README.md) | Daily detective audit of IAM Identity Center: admin or wildcard permission sets, direct-to-user assignments, unused permission sets |
| [`trust-policy-auditor`](../modules/trust-policy-auditor/README.md) | Daily detective audit of who can reach in from outside: OIDC trust without a pinned `sub`/`aud`, cross-account and `"*"` trust, open Lambda function policies, RAM shares outside the organization. Single account or organization-wide |
| [`rds-access-auditor`](../modules/rds-access-auditor/README.md) | Daily detective audit of RDS and Aurora access: public exposure with open security groups, unmanaged master passwords, IAM auth off, TLS not enforced, IAM `rds-db:connect` as any user or the master user. Ships a read-only SQL audit of PostgreSQL role grants |
| [`secret-access-burst-detector`](../modules/secret-access-burst-detector/README.md) | Scheduled detective check of CloudTrail logs: reports a principal with a burst of denied API calls and a successful secret or parameter read in the same window. Off by default |
| [`weak-tls-traffic-detector`](../modules/weak-tls-traffic-detector/README.md) | Scheduled detective check of live TLS (NSA PP-26-4956 action 6): grades the version, cipher and key exchange group recorded in CloudTrail `tlsDetails` and ALB connection / NLB access logs, and imports weak or legacy connections into Security Hub. Off by default |
| [`account-baseline`](../modules/account-baseline/README.md) | EBS default encryption, S3 account public access block, optional default-VPC/SG lockdown, backup vault with opt-in Vault Lock and deny-delete vault policy |
| [`ecr-hardened`](../modules/ecr-hardened/README.md) | KMS-encrypted ECR repository, tag immutability, scan-on-push |
| [`ecs-fargate-hardened`](../modules/ecs-fargate-hardened/README.md) | ECS cluster with Container Insights and KMS-encrypted logging (incl. ECS Exec) |
| [`eks-hardened`](../modules/eks-hardened/README.md) | EKS cluster with KMS secrets envelope encryption, full control-plane logging, private-only endpoint |
| [`fips-vpc-endpoints`](../modules/fips-vpc-endpoints/README.md) | VPC interface endpoints: see the module's `variables.tf` for which services genuinely have FIPS-suffixed endpoints and which don't |
| [`network-perimeter-vpc`](../modules/network-perimeter-vpc/README.md) | 3-tier VPC with KMS-encrypted Flow Logs and a locked-down default security group |
| [`org-governance`](../modules/org-governance/README.md) | Workload-perimeter SCP, AI-services opt-out policy, centralized backup policy |
| [`org-scp-boundary`](../modules/org-scp-boundary/README.md) | Region-lock SCP, security-service protection, insecure-transport deny, MFA-removal deny, optional IMDSv2 enforcement |
| [`rds-postgres-hardened`](../modules/rds-postgres-hardened/README.md) | Multi-AZ PostgreSQL with enforced TLS, KMS encryption, managed master password |
| [`stale-account-detector`](../modules/stale-account-detector/README.md) | Reports unused IAM credentials, roles, Identity Center access and idle accounts across the organization |
| [`ssm-patching-hardened`](../modules/ssm-patching-hardened/README.md) | Automated patch baseline, weekly maintenance window, KMS-encrypted patch logs |
| [`waf-hardened`](../modules/waf-hardened/README.md) | Regional WAFv2 with AWS-managed rule groups, rate limiting, KMS-encrypted logging |
| [`iam-access-control`](../modules/iam-access-control/README.md) | Access Analyzer, permission boundary, enforced-MFA group, root usage alerting |
| [`logging-monitoring`](../modules/logging-monitoring/README.md) | 14 CIS/Security Hub CloudWatch metric-filter + alarm pairs, plus IAM and Identity Center MFA-change alarms and an optional unexpected-secret-read alarm |
| [`moderate/network-boundary/vpc-flow-logs`](../moderate/network-boundary/vpc-flow-logs/README.md) | VPC Flow Logs to encrypted S3, for an existing VPC |
| [`moderate/network-boundary/default-security-group-lockdown`](../moderate/network-boundary/default-security-group-lockdown/README.md) | Strips all rules from an existing VPC's default security group (native resource; no custom scripting needed, unlike CFN) |
| [`moderate/data-protection/kms-cmk-baseline`](../moderate/data-protection/kms-cmk-baseline/README.md) | Reusable customer-managed KMS key for encryption at rest |
| [`incident-notifications`](../modules/incident-notifications/README.md) | Aggregated SNS topic for high-severity GuardDuty/Security Hub findings |

## Native resources instead of custom Lambdas

Unlike CloudFormation, the Terraform AWS provider has native resources for
a couple of things that required Lambda-backed custom resources in the CFN
version of this library: `aws_iam_account_password_policy` and
`aws_guardduty_organization_configuration` both exist for real. Where
that's true, the module here is simpler and more idiomatic than its CFN
counterpart; where Terraform has the same kind of gap CloudFormation did,
the module says so directly in its README.
