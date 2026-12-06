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
  source                          = "../../../modules/eks-hardened"
  kms_key_deletion_window_in_days = 7 # proof: shortest window

  cluster_name       = "${local.name}-eks"
  private_subnet_ids = module.vpc.application_subnet_ids # EKS needs 2 AZs
  log_retention_days = 1
}

# --- RDS PostgreSQL -----------------------------------------------------------

module "rds" {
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
