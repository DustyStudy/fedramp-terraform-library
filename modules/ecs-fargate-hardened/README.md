# ecs-fargate-hardened

An ECS cluster with Container Insights enabled and KMS-encrypted
CloudWatch Logs, including encrypted ECS Exec (`aws ecs execute-command`)
session logging.

## Usage

```hcl
module "ecs_fargate_hardened" {
  source              = "../../modules/ecs-fargate-hardened"
  cluster_name        = "my-cluster"
  log_retention_days  = 365
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| AU-12, SC-13 | KSI-MLA-LET |

## Notes

- This module creates the *cluster*, not task definitions or services —
  bring your own `aws_ecs_task_definition`/`aws_ecs_service` and reference
  `cluster_arn` from this module's outputs.
- **ECS Exec needs an additional KMS grant this module doesn't provide.**
  The KMS key here covers CloudWatch Logs delivery. ECS Exec's interactive
  session data channel separately requires `kms:GenerateDataKey`/
  `kms:Decrypt` for whichever IAM principals actually run
  `execute-command` — since a reusable module can't know who those
  principals are, grant that access from your root configuration (an
  additional key-policy statement, or an IAM identity policy on those
  roles).
- `log_retention_days` defaults to 365 to match FedRAMP Moderate's
  one-year audit log retention expectation; override for High if your SSP
  calls for longer.

## GovCloud

- Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1`
  with FIPS endpoints on, on 2026-12-06 (hashicorp/aws 6.73.0): 3 to add
  (KMS key, log group, cluster). Every ARN was in the `aws-us-gov`
  partition, and the logs service principal was
  `logs.us-gov-west-1.amazonaws.com`.
- No input changes are needed. ARNs come from `data.aws_partition` and the
  logs principal from the current region.
- The first ECS cluster in an account creates the `AWSServiceRoleForECS`
  service-linked role. The deploying principal needs
  `iam:CreateServiceLinkedRole` for `ecs.amazonaws.com` unless that role
  already exists.
- Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| cluster_name | Name of the ECS Cluster | `string` | n/a | yes |
| kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates. | `number` | `30` | no |
| log_retention_days | CloudWatch Log retention in days (FedRAMP requires >= 365) | `number` | `365` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| cluster_arn | n/a |
| log_group_arn | n/a |
<!-- END_TF_DOCS -->
