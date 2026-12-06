# GovCloud live proof, network side. Deploys four modules into the TEST
# GovCloud org's dev account for a few hours:
#
#   network-perimeter-vpc: a private VPC in 2 AZs, no internet gateway, no
#     NAT, flow logs to a CMK-encrypted log group, Route 53 Resolver DNS
#     Firewall on.
#   fips-vpc-endpoints: the module's GovCloud default endpoint set (4 -fips
#     and 10 standard interface endpoints plus the S3 gateway) in ONE subnet.
#   eks-hardened: control plane only, private endpoint, no node groups.
#   rds-postgres-hardened: smallest orderable class, Multi-AZ (fixed in the
#     module), in the database subnets.
#   ftlgov-net-probe: a stdlib Lambda in one app subnet that probe.py invokes
#     to test the database path from inside the VPC (and make flow records).
#
# The cost_guard SCP (denies VPC endpoints, NAT, load balancers) must be
# detached from the dev OU before apply and reattached after destroy. See
# README.md for apply, probe and teardown.

terraform {
  required_version = ">= 1.12"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0, < 7.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.4, < 3.0"
    }
  }
}

locals {
  # The test org allows only this region (region-restriction SCP).
  region    = "us-gov-west-1"
  name      = "ftlgov"
  vpc_cidr  = "10.100.0.0/16"
  app_cidrs = ["10.100.10.0/24", "10.100.20.0/24"]
  tags      = { Purpose = "fedramp-terraform-library-govcloud-proof" }
}

provider "aws" {
  region              = local.region
  profile             = var.dev_profile
  use_fips_endpoint   = true
  allowed_account_ids = [var.dev_account_id]

  default_tags {
    tags = local.tags
  }
}

# --- Network perimeter --------------------------------------------------------

module "vpc" {
  #checkov:skip=CKV_AWS_338: Fixture. One-day retention for a stack that lives a few hours.
  source                          = "../../../modules/network-perimeter-vpc"
  kms_key_deletion_window_in_days = 7 # proof: shortest window

  environment             = local.name
  vpc_cidr                = local.vpc_cidr
  availability_zones      = ["${local.region}a", "${local.region}b"]
  public_subnet_cidrs     = [] # no internet gateway, so no public tier
  app_subnet_cidrs        = local.app_cidrs
  db_subnet_cidrs         = ["10.100.100.0/24", "10.100.200.0/24"]
  enable_internet_gateway = false
  nat_gateway_mode        = "none"
  log_retention_days      = 1

  enable_dns_firewall = true
  # Off so terraform destroy can delete the association without a second apply.
  dns_firewall_mutation_protection = false
}

# --- FIPS VPC endpoints -------------------------------------------------------

module "endpoints" {
  source = "../../../modules/fips-vpc-endpoints"

  environment = local.name
  vpc_id      = module.vpc.vpc_id
  vpc_cidr    = local.vpc_cidr
  # One subnet: each interface endpoint bills per AZ-hour. Service lists stay
  # null so the module's GovCloud defaults are what gets proven.
  subnet_ids      = [module.vpc.application_subnet_ids[0]]
  route_table_ids = concat(module.vpc.application_route_table_ids, [module.vpc.database_route_table_id])
}

# --- EKS control plane --------------------------------------------------------

module "eks" {
  #checkov:skip=CKV_AWS_338: Fixture. One-day retention for a stack that lives a few hours.
  source                          = "../../../modules/eks-hardened"
  kms_key_deletion_window_in_days = 7 # proof: shortest window

  cluster_name       = "${local.name}-eks"
  private_subnet_ids = module.vpc.application_subnet_ids # EKS needs 2 AZs
  log_retention_days = 1
}

# --- RDS PostgreSQL -----------------------------------------------------------

module "rds" {
  #checkov:skip=CKV_AWS_338: Fixture. One-day retention for a stack that lives a few hours.
  source                          = "../../../modules/rds-postgres-hardened"
  kms_key_deletion_window_in_days = 7 # proof: shortest window

  db_name            = "${local.name}-postgres"
  instance_class     = var.rds_instance_class
  allocated_storage  = 20
  vpc_id             = module.vpc.vpc_id
  vpc_cidr           = local.vpc_cidr
  private_subnet_ids = module.vpc.database_subnet_ids
  log_retention_days = 1
}

# --- Network probe Lambda -----------------------------------------------------
# Talks to the database at the wire-protocol level from an app subnet: TCP and
# TLS on 5432, a refused plain startup, TCP 22 blocked. No password is sent.
# The RDS module's SG already allows 5432 from the VPC CIDR and the database
# NACL allows 5432 from the app CIDRs, so no module input changes.

locals {
  probe_name = "${local.name}-net-probe"
  db_host    = split(":", module.rds.db_instance_endpoint)[0]
}

data "archive_file" "net_probe" {
  type        = "zip"
  source_file = "${path.module}/net_probe.py"
  output_path = "${path.module}/.net_probe.zip"
}

resource "aws_security_group" "net_probe" {
  name        = local.probe_name
  description = "Network probe Lambda: egress to the VPC on 5432 and 22 only, no ingress"
  vpc_id      = module.vpc.vpc_id

  egress {
    description = "PostgreSQL to the database"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [local.vpc_cidr]
  }

  egress {
    description = "SSH attempt the database NACL must reject"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [local.vpc_cidr]
  }
}

resource "aws_cloudwatch_log_group" "net_probe" {
  #checkov:skip=CKV_AWS_158: Fixture. Holds a few probe-Lambda log lines for one proof run.
  #checkov:skip=CKV_AWS_338: Fixture. One-day retention for a stack that lives a few hours.
  name              = "/aws/lambda/${local.probe_name}"
  retention_in_days = 1
}

data "aws_iam_policy_document" "net_probe_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "net_probe" {
  name               = local.probe_name
  assume_role_policy = data.aws_iam_policy_document.net_probe_assume.json
}

# AWSLambdaVPCAccessExecutionRole equivalent; logs scoped to the probe's own log group.
data "aws_iam_policy_document" "net_probe" {
  #checkov:skip=CKV_AWS_111: Fixture. ENI actions on * as in AWSLambdaVPCAccessExecutionRole; Lambda's create-time check rejects scoped ENI resources.
  #checkov:skip=CKV_AWS_356: Fixture. Same reason; the Describe calls cannot be scoped.
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.net_probe.arn}:*"]
  }

  statement {
    sid       = "DescribeEni"
    actions   = ["ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets"]
    resources = ["*"] # Describe calls do not support resource scoping
  }

  statement {
    sid     = "ManageEni"
    actions = ["ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses"]
    # Same as AWSLambdaVPCAccessExecutionRole: Lambda's create-time check fails on scoped ENI resources.
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "net_probe" {
  name   = local.probe_name
  role   = aws_iam_role.net_probe.id
  policy = data.aws_iam_policy_document.net_probe.json
}

resource "aws_lambda_function" "net_probe" {
  #checkov:skip=CKV_AWS_50: Fixture. Invoked once per proof run; no tracing needed.
  #checkov:skip=CKV_AWS_115: Fixture. Invoked once per proof run.
  #checkov:skip=CKV_AWS_116: Fixture. Invoked synchronously by the probe, which reads the result.
  #checkov:skip=CKV_AWS_173: Fixture. The only variables are the database host and port.
  #checkov:skip=CKV_AWS_272: Fixture. Code is built from this repository at plan time.
  function_name    = local.probe_name
  role             = aws_iam_role.net_probe.arn
  runtime          = "python3.12"
  handler          = "net_probe.handler"
  filename         = data.archive_file.net_probe.output_path
  source_code_hash = data.archive_file.net_probe.output_base64sha256
  timeout          = 30
  memory_size      = 128

  vpc_config {
    subnet_ids         = [module.vpc.application_subnet_ids[0]]
    security_group_ids = [aws_security_group.net_probe.id]
  }

  environment {
    variables = { DB_HOST = local.db_host, DB_PORT = "5432" }
  }

  # Lambda checks the ENI permissions at create time; the log group must exist first.
  depends_on = [aws_iam_role_policy.net_probe, aws_cloudwatch_log_group.net_probe]
}
