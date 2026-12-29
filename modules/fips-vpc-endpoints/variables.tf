variable "environment" {
  description = "Deployment environment name"
  type        = string
  default     = "fedramp"
}

variable "vpc_id" {
  description = "VPC ID where endpoints will be provisioned"
  type        = string
}

variable "vpc_cidr" {
  description = "VPC CIDR block allowed to communicate with endpoints"
  type        = string
}

variable "subnet_ids" {
  description = "Subnet IDs for Interface Endpoints (must be private/isolated)"
  type        = list(string)
}

variable "route_table_ids" {
  description = "Route table IDs for S3 Gateway Endpoint"
  type        = list(string)
}

variable "fips_endpoint_services" {
  description = <<-EOT
    FIPS-suffixed VPC endpoint services to create (e.g. 'kms-fips' resolves
    to com.amazonaws.<region>.kms-fips). null picks a default by partition:
    commercial gets kms-fips, ec2-fips and sts-fips; GovCloud (aws-us-gov)
    gets kms-fips, secretsmanager-fips, ecr-fips.api and ecr-fips.dkr,
    because us-gov-west-1 has no ec2-fips or sts-fips service. Which -fips
    services exist differs by partition and region (for example sqs-fips,
    rds-fips and dynamodb-fips exist in some commercial regions but not in
    us-gov-west-1). A name that does not exist in the region fails at plan.
    https://docs.aws.amazon.com/vpc/latest/privatelink/aws-services-privatelink-support.html
  EOT
  type        = list(string)
  default     = null

  validation {
    condition     = var.fips_endpoint_services == null || alltrue([for s in coalesce(var.fips_endpoint_services, []) : strcontains(s, "-fips")])
    error_message = "Every fips_endpoint_services entry must be a -fips service name (e.g. kms-fips, ecr-fips.api). Put plain service names in standard_endpoint_services."
  }
}

variable "standard_endpoint_services" {
  description = <<-EOT
    Ordinary (non -fips) interface endpoints. null picks a default by
    partition: secretsmanager, ssm, ssmmessages, ec2messages, ecr.api,
    ecr.dkr, logs and monitoring everywhere, plus ec2, kms and sts in
    GovCloud (aws-us-gov). These endpoints answer the standard service hostnames.
    Where a -fips service also exists (in us-gov-west-1: kms-fips,
    secretsmanager-fips, ecr-fips.api, ecr-fips.dkr), clients only use it if
    they request the FIPS hostname (use_fips_endpoint / AWS_USE_FIPS_ENDPOINT=true, or the
    *.dkr.ecr-fips registry host); the standard endpoint stays for clients
    that do not. Deploying these endpoints does not by itself give
    FIPS-validated cryptography.
  EOT
  type        = list(string)
  default     = null
}

variable "create_ecr_fips_private_zone" {
  description = "Create a private hosted zone that sends ecr-fips.<region>.amazonaws.com to the ecr-fips.api endpoint. Applies only when the ecr-fips.api and ecr-fips.dkr endpoints are both created. Set to false if the VPC already has a zone for this name."
  type        = bool
  default     = true
}
