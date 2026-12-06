# ecr-hardened

A KMS-encrypted ECR repository with immutable tags, scan-on-push, and a
lifecycle policy that expires untagged images after 14 days while
retaining the most recent 30 tagged production images.

## Usage

```hcl
module "ecr_hardened" {
  source          = "../../modules/ecr-hardened"
  repository_name = "my-service"
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| RA-5, SC-28, SC-12 | KSI-SVC-SIN, KSI-SVC-VRI |

## Notes

- **Pushing and pulling need no KMS permissions.** ECR adds grants to the
  key when the repository is created and uses them to encrypt and decrypt
  image layers. The principal that creates or deletes the repository (the
  role running Terraform) needs `kms:CreateGrant`, `kms:RetireGrant` and
  `kms:DescribeKey` on the key. Don't revoke the grants ECR creates:
  pushes and pulls stop working at once.
- The lifecycle policy keeps the newest 30 images for each of the tag
  prefixes `v`, `prod` and `release` (one rule per prefix). Images tagged some
  other way (e.g. a bare commit SHA) aren't covered by that rule and will
  accumulate — adjust the prefixes or add a rule if your tagging
  convention differs.
- **Teardown.** The repository does not set `force_delete`, so a destroy
  fails with `RepositoryNotEmptyException` while the repository holds
  images. Delete the images first (`aws ecr batch-delete-image`). The CMK
  then stays pending deletion for 30 days.

## GovCloud

Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1` with
`use_fips_endpoint = true` on 2026-12-06: 3 resources. Every ARN is built
from the partition, so the key policy names `arn:aws-us-gov:iam::<account>:root`. No
inputs differ.

- The FIPS endpoint `ecr-fips.us-gov-west-1.amazonaws.com` answered a
  read-only `get-registry-scanning-configuration` call.
- `scan_on_push` gives basic scanning while the registry scan type is
  `BASIC` (the default). Enhanced scanning needs Amazon Inspector and a
  registry-level `ENHANCED` setting, which this module does not manage.

Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| repository_name | Name of the hardened ECR repository | `string` | n/a | yes |
| kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates. | `number` | `30` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| repository_arn | n/a |
| repository_url | n/a |
<!-- END_TF_DOCS -->
