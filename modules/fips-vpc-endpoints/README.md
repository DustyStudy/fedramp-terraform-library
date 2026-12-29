# fips-vpc-endpoints

VPC interface endpoints in two lists, `-fips` endpoint services and
ordinary ones that answer the standard hostnames, plus a Gateway endpoint
for S3.

## Usage

```hcl
module "fips_vpc_endpoints" {
  source          = "../../modules/fips-vpc-endpoints"
  vpc_id          = var.vpc_id
  vpc_cidr        = var.vpc_cidr
  subnet_ids      = var.private_subnet_ids
  route_table_ids = var.private_route_table_ids
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| AC-3, SC-7, SC-8, SC-13 | KSI-CNA-RNT, KSI-SVC-VCM |

## Notes

- **Read this before assuming "FIPS module" means "FIPS everywhere."**
  `fips_endpoint_services` creates `-fips` PrivateLink endpoints.
  `standard_endpoint_services` creates ordinary endpoints that answer the
  standard service hostnames. Leave both `null` to get a default for the
  current partition (see the GovCloud section). Which `-fips` services
  exist differs by partition and region: check the
  [PrivateLink list](https://docs.aws.amazon.com/vpc/latest/privatelink/aws-services-privatelink-support.html)
  or `aws ec2 describe-vpc-endpoint-services` before you add one.
- The module looks up every interface service name with
  `data "aws_vpc_endpoint_service"`, so a name that does not exist in the
  region fails at plan instead of at apply. Plan needs
  `ec2:DescribeVpcEndpointServices`.
- A `-fips` endpoint only helps clients that request the FIPS hostname
  (`use_fips_endpoint = true`, `AWS_USE_FIPS_ENDPOINT=true`, or the
  `*.dkr.ecr-fips` registry host). Deploying this module does not by itself
  meet a FIPS-validated-crypto requirement.
- With both `ecr-fips.api` and `ecr-fips.dkr`, the module also creates a
  private hosted zone for
  `ecr-fips.<region>.amazonaws.com`. AWS SDKs in FIPS mode and Fargate in
  GovCloud call that name, and the endpoint's own private DNS does not
  answer it. Set `create_ecr_fips_private_zone = false` if the VPC already
  has a zone for it.
- ECS Exec needs the plain `kms` endpoint in a VPC with no internet path:
  the agent in a Fargate task does not call the FIPS hostname. The GovCloud
  defaults include it. The commercial defaults do not, so add `kms` to
  `standard_endpoint_services` there if you use ECS Exec.
- The commercial defaults (`kms-fips`, `ec2-fips`, `sts-fips` plus the
  standard list) were checked against the commercial PrivateLink list.

## Upgrading

- `fips_endpoint_services` now accepts only `-fips` names. A plain name
  there (for example `ec2`) fails validation: move it to
  `standard_endpoint_services`. That changes its resource address, so
  move the state first to keep the endpoint instead of replacing it:

  ```sh
  terraform state mv 'module.<name>.aws_vpc_endpoint.fips_services["ec2"]' 'module.<name>.aws_vpc_endpoint.standard_services["ec2"]'
  ```

- In GovCloud, or wherever you list both `ecr-fips` services, the next apply adds a
  private hosted zone and one record. The deployment role needs Route 53
  permissions for them.
- In GovCloud the next apply also adds a `kms` endpoint. If the VPC already
  has one with private DNS, remove it or set `standard_endpoint_services`
  yourself, or the apply fails.
- The plan role now needs `ec2:DescribeVpcEndpointServices` for the
  service-name lookup.
- With a module-level `depends_on` on a resource that changes in the same
  plan, the partition data source and the defaults built from it are
  unknown at plan time. Pass `fips_endpoint_services` and
  `standard_endpoint_services` explicitly in that case.

## GovCloud

- Planned with `terraform plan` against `aws-us-gov` `us-gov-west-1` with
  FIPS endpoints on 2026-12-06, using the defaults at the time.
- On the same date, `describe-vpc-endpoint-services` in `us-gov-east-1`
  listed every default service too. No plan was run there.
- us-gov-west-1 has no `ec2-fips`, `sts-fips`, `sqs-fips`, `rds-fips` or
  `dynamodb-fips` endpoint service. It does have `kms-fips`,
  `secretsmanager-fips`, `ecr-fips.api`, `ecr-fips.dkr`, `ecs-fips`,
  `s3-fips` and `ebs-fips`.
- With both lists left `null` in `aws-us-gov`, the module creates
  `kms-fips`, `secretsmanager-fips`, `ecr-fips.api` and `ecr-fips.dkr`, the
  standard list plus plain `ec2`, `kms` and `sts`, and the S3 gateway
  endpoint. That is 15 interface endpoints, each billed per AZ per hour.
- To cut cost, set both lists yourself. Drop a standard endpoint
  (for example `secretsmanager`) only when every client uses its FIPS
  hostname.
- Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| route_table_ids | Route table IDs for S3 Gateway Endpoint | `list(string)` | n/a | yes |
| subnet_ids | Subnet IDs for Interface Endpoints (must be private/isolated) | `list(string)` | n/a | yes |
| vpc_cidr | VPC CIDR block allowed to communicate with endpoints | `string` | n/a | yes |
| vpc_id | VPC ID where endpoints will be provisioned | `string` | n/a | yes |
| create_ecr_fips_private_zone | Create a private hosted zone that sends ecr-fips.<region>.amazonaws.com to the ecr-fips.api endpoint. Applies only when the ecr-fips.api and ecr-fips.dkr endpoints are both created. Set to false if the VPC already has a zone for this name. | `bool` | `true` | no |
| environment | Deployment environment name | `string` | `"fedramp"` | no |
| fips_endpoint_services | FIPS-suffixed VPC endpoint services to create (e.g. 'kms-fips' resolves to com.amazonaws.<region>.kms-fips). null picks a default by partition: commercial gets kms-fips, ec2-fips and sts-fips; GovCloud (aws-us-gov) gets kms-fips, secretsmanager-fips, ecr-fips.api and ecr-fips.dkr, because us-gov-west-1 has no ec2-fips or sts-fips service. Which -fips services exist differs by partition and region (for example sqs-fips, rds-fips and dynamodb-fips exist in some commercial regions but not in us-gov-west-1). A name that does not exist in the region fails at plan. https://docs.aws.amazon.com/vpc/latest/privatelink/aws-services-privatelink-support.html | `list(string)` | `null` | no |
| standard_endpoint_services | Ordinary (non -fips) interface endpoints. null picks a default by partition: secretsmanager, ssm, ssmmessages, ec2messages, ecr.api, ecr.dkr, logs and monitoring everywhere, plus ec2, kms and sts in GovCloud (aws-us-gov). These endpoints answer the standard service hostnames. Where a -fips service also exists (in us-gov-west-1: kms-fips, secretsmanager-fips, ecr-fips.api, ecr-fips.dkr), clients only use it if they request the FIPS hostname (use_fips_endpoint / AWS_USE_FIPS_ENDPOINT=true, or the *.dkr.ecr-fips registry host); the standard endpoint stays for clients that do not. Deploying these endpoints does not by itself give FIPS-validated cryptography. | `list(string)` | `null` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| endpoint_security_group_id | n/a |
| fips_endpoint_ids | IDs of the -fips interface endpoints (fips_endpoint_services), keyed by service name |
| standard_endpoint_ids | IDs of the ordinary (non -fips) interface endpoints (standard_endpoint_services), keyed by service name. A service can also have a -fips endpoint in fips_endpoint_ids. |
<!-- END_TF_DOCS -->
