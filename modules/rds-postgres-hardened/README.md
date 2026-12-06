# rds-postgres-hardened

A Multi-AZ PostgreSQL RDS instance with enforced TLS (`rds.force_ssl`),
KMS storage encryption, AWS-managed master password (Secrets Manager,
not a Terraform-state secret), IAM database authentication, and enhanced
monitoring.

## Usage

```hcl
module "rds_postgres_hardened" {
  source              = "../../modules/rds-postgres-hardened"
  db_name             = "my-app-db"
  instance_class      = "db.r6g.large"
  vpc_id              = var.vpc_id
  vpc_cidr            = var.vpc_cidr
  private_subnet_ids  = var.database_subnet_ids
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| CP-9, CP-10, SC-8, SC-12, SC-28, IA-5 | KSI-SVC-SIN, KSI-SVC-VCM |

## Notes

- **The master password is never in Terraform state.** `manage_master_user_password
  = true` delegates credential generation and rotation to RDS/Secrets
  Manager; retrieve it via `master_user_secret_arn` (this module's
  output) at connection time, don't expect a `password` attribute.
- The security group has ingress restricted to `var.vpc_cidr` on 5432 and
  zero outbound egress — this is a backend data-tier sink by design.
  Application layers connect in; the database doesn't need to call out.
- `deletion_protection = true` and `skip_final_snapshot = false` are both
  hardcoded, not variables — deleting this instance via `terraform
  destroy` will fail until you deliberately disable deletion protection,
  and a final snapshot is always taken. That's intentional for a
  FedRAMP-track database. A root config cannot change either setting; see
  Teardown below.
- `engine_version` defaults to the major version only (`"16"`). With
  `auto_minor_version_upgrade = true`, RDS picks the current minor version
  and later minor upgrades do not show as drift. Setting a full version
  such as `"16.9"` only chooses the starting minor version. The parameter
  group family (`postgres16`) is derived from the major version.
- Changing the major version of an existing database is not a one-variable
  change: `allow_major_version_upgrade` is hardcoded to `false` and the
  parameter group keeps one fixed name, so plan a major upgrade
  separately.
- The module creates the `/aws/rds/instance/<db_name>/postgresql` and
  `/upgrade` log groups itself, encrypted with the module's CMK and kept
  for `log_retention_days` (default 365). If RDS already created them for
  an existing database, import them before applying:

  ```hcl
  import {
    to = module.rds_postgres_hardened.aws_cloudwatch_log_group.rds["postgresql"]
    id = "/aws/rds/instance/my-app-db/postgresql"
  }

  import {
    to = module.rds_postgres_hardened.aws_cloudwatch_log_group.rds["upgrade"]
    id = "/aws/rds/instance/my-app-db/upgrade"
  }
  ```

  RDS creates a log group only when it first writes to it, so the
  `upgrade` group may not exist yet; leave out its `import` block in that
  case.

## Teardown

1. Turn off deletion protection outside Terraform:
   `aws rds modify-db-instance --db-instance-identifier <db_name> --no-deletion-protection --apply-immediately`.
2. Run `terraform destroy`. RDS takes `<db_name>-final-snapshot`, deletes
   the automated backups, and the module's CMK is scheduled for deletion
   after `kms_key_deletion_window_in_days` (default 30).
3. The final snapshot is encrypted with that CMK and is not in Terraform
   state. It cannot be restored once the key is pending deletion. To keep
   it, copy it under another key first, or cancel the key deletion inside
   that window and then turn the key back on with
   `aws kms enable-key` (a cancelled key stays disabled). Otherwise delete it with
   `aws rds delete-db-snapshot`.
4. The snapshot bills as snapshot storage until you delete it.
5. The snapshot name is fixed, so a later destroy with the same `db_name`
   fails while the old snapshot still exists.

## GovCloud

- Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1`
  with FIPS endpoints on, on 2026-12-06: 9 resources. Every ARN used
  `arn:aws-us-gov:`, and the service principals were
  `logs.us-gov-west-1.amazonaws.com` and `monitoring.rds.amazonaws.com`.
- No input changes are needed. ARNs come from `data.aws_partition`.
- PostgreSQL 16 (family `postgres16`) is offered in `us-gov-west-1`, and
  `db.r6g.large` and `db.t4g.micro` both support Multi-AZ, gp3,
  Performance Insights, IAM authentication and Enhanced Monitoring there.
- The defaults (`db.r6g.large`, Multi-AZ, 100 GB) cost hundreds of dollars
  a month. For a test run, set `instance_class = "db.t4g.micro"` and
  `allocated_storage = 20`.
- Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| private_subnet_ids | List of private isolated subnet IDs across at least 2 Availability Zones | `list(string)` | n/a | yes |
| vpc_cidr | VPC CIDR allowed to communicate with the database | `string` | n/a | yes |
| vpc_id | VPC ID where the database resides | `string` | n/a | yes |
| admin_username | Master DB username | `string` | `"dbadmin"` | no |
| allocated_storage | Initial storage in GB | `number` | `100` | no |
| db_name | Database instance identifier | `string` | `"fedramp-postgres-db"` | no |
| engine_version | PostgreSQL engine version. Give the major version only (for example "16") so that automatic minor version upgrades never show as drift; a full "major.minor" pins the starting minor version. The parameter group family is derived from the major version | `string` | `"16"` | no |
| instance_class | RDS DB instance compute class | `string` | `"db.r6g.large"` | no |
| kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates. | `number` | `30` | no |
| log_retention_days | Retention period, in days, for the encrypted PostgreSQL and upgrade log groups | `number` | `365` | no |
| max_allocated_storage | Upper storage auto-scaling threshold in GB | `number` | `500` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| db_instance_arn | ARN of the RDS instance |
| db_instance_endpoint | Connection endpoint for the RDS instance |
| master_user_secret_arn | Secrets Manager secret ARN containing master database credentials |
<!-- END_TF_DOCS -->
