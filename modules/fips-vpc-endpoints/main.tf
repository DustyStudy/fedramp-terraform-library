locals {
  region   = data.aws_region.current.region
  govcloud = data.aws_partition.current.partition == "aws-us-gov"

  # -fips PrivateLink services differ by partition. us-gov-west-1 (checked
  # 2026-12-06) has kms-fips, secretsmanager-fips and ecr-fips.api/.dkr, but
  # no ec2-fips or sts-fips, so GovCloud gets the plain ec2/sts endpoints.
  fips_endpoint_services = var.fips_endpoint_services != null ? var.fips_endpoint_services : local.govcloud ? [
    "kms-fips",
    "secretsmanager-fips",
    "ecr-fips.api",
    "ecr-fips.dkr",
  ] : ["kms-fips", "ec2-fips", "sts-fips"]

  standard_endpoint_services = var.standard_endpoint_services != null ? var.standard_endpoint_services : concat(
    ["secretsmanager", "ssm", "ssmmessages", "ec2messages", "ecr.api", "ecr.dkr", "logs", "monitoring"],
    # kms: the ECS Exec agent in a Fargate task calls the plain KMS hostname.
    local.govcloud ? ["ec2", "kms", "sts"] : [],
  )

  # The zone also hides the public dkr.ecr-fips names below it, so it needs the
  # ecr-fips.dkr endpoint, whose own private DNS answers them.
  ecr_fips_zone = var.create_ecr_fips_private_zone && length(setsubtract(["ecr-fips.api", "ecr-fips.dkr"], local.fips_endpoint_services)) == 0
}

data "aws_region" "current" {}

data "aws_partition" "current" {}

# Plan-time existence check: a service name that is not offered in this
# region fails here ("no matching EC2 VPC Endpoint Service found") instead of
# at apply with InvalidServiceName.
data "aws_vpc_endpoint_service" "interface" {
  for_each = toset(concat(local.fips_endpoint_services, local.standard_endpoint_services))

  service_name = "com.amazonaws.${local.region}.${each.value}"
  service_type = "Interface"
}

# Security group for all interface endpoints, -fips and standard (TLS only, no outbound egress required)
resource "aws_security_group" "endpoints" {
  #checkov:skip=CKV_AWS_23:Interface endpoints receive TLS traffic and do not initiate egress
  name        = "${var.environment}-fips-vpce-sg"
  description = "Security group for FIPS-validated VPC interface endpoints"
  vpc_id      = var.vpc_id

  ingress {
    description = "Allow inbound TLS from VPC CIDR"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress = []

  tags = {
    Name = "${var.environment}-fips-vpce-sg"
  }
}

# -fips interface endpoints. Only clients that request the FIPS hostname use them.
resource "aws_vpc_endpoint" "fips_services" {
  for_each = toset(local.fips_endpoint_services)

  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${local.region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = var.subnet_ids
  security_group_ids  = [aws_security_group.endpoints.id]

  tags = {
    Name = "${var.environment}-${each.value}-fips-vpce"
  }

  lifecycle {
    precondition {
      condition     = data.aws_vpc_endpoint_service.interface[each.value].service_name != ""
      error_message = "The endpoint service lookup must succeed before the endpoint is created."
    }
  }
}

# The ecr-fips.api endpoint's private DNS answers api.ecr-fips.<region> but not
# ecr-fips.<region>, the name AWS SDKs in FIPS mode and Fargate in GovCloud
# call. Without this zone that name resolves to a public address. The
# endpoint's certificate covers it.
resource "aws_route53_zone" "ecr_fips" {
  count = local.ecr_fips_zone ? 1 : 0

  name    = "ecr-fips.${local.region}.${data.aws_partition.current.dns_suffix}"
  comment = "Sends the ECR FIPS API hostname to the ecr-fips.api VPC endpoint"

  vpc {
    vpc_id = var.vpc_id
  }

  tags = {
    Name = "${var.environment}-ecr-fips-zone"
  }
}

resource "aws_route53_record" "ecr_fips" {
  count = local.ecr_fips_zone ? 1 : 0

  zone_id = aws_route53_zone.ecr_fips[0].zone_id
  name    = aws_route53_zone.ecr_fips[0].name
  type    = "A"

  alias {
    name                   = aws_vpc_endpoint.fips_services["ecr-fips.api"].dns_entry[0].dns_name
    zone_id                = aws_vpc_endpoint.fips_services["ecr-fips.api"].dns_entry[0].hosted_zone_id
    evaluate_target_health = false
  }
}

# Ordinary interface endpoints, which answer the standard service hostnames.
# A service can also have a -fips endpoint above (in GovCloud: kms,
# secretsmanager and ecr); see standard_endpoint_services in variables.tf.
resource "aws_vpc_endpoint" "standard_services" {
  for_each = toset(local.standard_endpoint_services)

  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${local.region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = var.subnet_ids
  security_group_ids  = [aws_security_group.endpoints.id]

  tags = {
    Name = "${var.environment}-${each.value}-vpce"
  }

  lifecycle {
    precondition {
      condition     = data.aws_vpc_endpoint_service.interface[each.value].service_name != ""
      error_message = "The endpoint service lookup must succeed before the endpoint is created."
    }
  }
}

# Gateway Endpoint for S3
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = var.vpc_id
  service_name      = "com.amazonaws.${local.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = var.route_table_ids

  tags = {
    Name = "${var.environment}-s3-gateway-endpoint"
  }
}
