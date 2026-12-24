# GovCloud live proof, data plane. Uses what the other dev stacks deploy, so
# apply it after member-baseline, member-network and member-auditors, and
# destroy it first:
#
#   ALB with TLS behind the member-baseline web ACL, with connection logs
#   NLB with a TLS listener and access logs
#   weak-tls-traffic-detector reading both log types (its ELB path) and the
#     member-auditors trail's log group
#   ftlgov-dp-client: a stdlib Lambda in the app subnet that sends the requests
#   a task definition for the hardened ECS cluster and ECR repository
#   one Amazon Linux 2023 node, months behind on patches, in the patch group
#
# See README.md for apply, probe and teardown.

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
    tls = {
      source  = "hashicorp/tls"
      version = ">= 4.0, < 5.0"
    }
  }
}

locals {
  # The test org allows only this region (region-restriction SCP).
  region = "us-gov-west-1"
  base   = "ftlgov" # name prefix of the other dev stacks
  name   = "ftlgov-dp"
  tags   = { Purpose = "fedramp-terraform-library-govcloud-proof" }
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

data "aws_partition" "current" {}

locals {
  partition = data.aws_partition.current.partition
}

# --- What the other dev stacks created ------------------------------------------

data "aws_eks_cluster" "network" {
  name = "${local.base}-eks" # its subnets are member-network's two app subnets
}

data "aws_vpc" "this" {
  id = data.aws_eks_cluster.network.vpc_config[0].vpc_id
}

data "aws_subnet" "app" {
  for_each = data.aws_eks_cluster.network.vpc_config[0].subnet_ids
  id       = each.value
}

data "aws_wafv2_web_acl" "hardened" {
  name  = "${local.base}-fedramp-waf-acl"
  scope = "REGIONAL"
}

data "aws_ecr_repository" "hardened" {
  name = "${local.base}-ecr"
}

data "aws_ecs_cluster" "hardened" {
  cluster_name = "${local.base}-cluster"
}

data "aws_cloudwatch_log_group" "ecs" {
  name = "/aws/ecs/${local.base}-cluster"
}

data "aws_iam_policy" "patch_log_writer" {
  name = "${local.base}-ssm-patch-log-writer"
}

data "aws_sqs_queue" "incident_capture" {
  name = "${local.base}-capture" # member-baseline's queue on the incident topic
}

data "aws_ec2_managed_prefix_list" "s3" {
  name = "com.amazonaws.${local.region}.s3"
}

locals {
  # Sorted by CIDR: the interface endpoints are in the first one.
  app_subnet_ids = [
    for pair in sort([for s in data.aws_subnet.app : "${s.cidr_block} ${s.id}"]) : split(" ", pair)[1]
  ]
}

# --- Security groups --------------------------------------------------------------

resource "aws_security_group" "lb" {
  name        = "${local.name}-lb"
  description = "Proof load balancers: TLS from the VPC, no egress"
  vpc_id      = data.aws_vpc.this.id

  ingress {
    description = "TLS from the VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [data.aws_vpc.this.cidr_block]
  }

  egress = []
}

resource "aws_security_group" "client" {
  name        = "${local.name}-client"
  description = "Proof client, task and node: no ingress, TLS egress to the VPC and S3"
  vpc_id      = data.aws_vpc.this.id

  egress {
    description = "TLS to the load balancers and interface endpoints"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [data.aws_vpc.this.cidr_block]
  }

  egress {
    description     = "TLS to S3 (image layers, Amazon Linux repositories) through the gateway endpoint"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    prefix_list_ids = [data.aws_ec2_managed_prefix_list.s3.id]
  }
}

# --- Load balancers ---------------------------------------------------------------

resource "tls_private_key" "lb" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "lb" {
  private_key_pem       = tls_private_key.lb.private_key_pem
  validity_period_hours = 168
  allowed_uses          = ["digital_signature", "key_encipherment", "server_auth"]

  subject {
    common_name = "${local.name}.proof.internal"
  }
}

resource "aws_acm_certificate" "lb" {
  private_key      = tls_private_key.lb.private_key_pem
  certificate_body = tls_self_signed_cert.lb.cert_pem

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb" "alb" {
  #checkov:skip=CKV_AWS_150: Fixture. Must be destroyable without manual steps.
  #checkov:skip=CKV_AWS_91: Fixture. Connection logs are on; the detector does not read ALB access logs.
  name                       = "${local.name}-alb"
  internal                   = true
  load_balancer_type         = "application"
  subnets                    = local.app_subnet_ids
  security_groups            = [aws_security_group.lb.id]
  drop_invalid_header_fields = true

  connection_logs {
    bucket  = aws_s3_bucket.elb_logs.id
    prefix  = "alb"
    enabled = true
  }

  depends_on = [aws_s3_bucket_policy.elb_logs]
}

resource "aws_lb_listener" "alb" {
  load_balancer_arn = aws_lb.alb.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04"
  certificate_arn   = aws_acm_certificate.lb.arn

  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "proof"
      status_code  = "200"
    }
  }
}

resource "aws_wafv2_web_acl_association" "alb" {
  resource_arn = aws_lb.alb.arn
  web_acl_arn  = data.aws_wafv2_web_acl.hardened.arn
}

resource "aws_lb" "nlb" {
  #checkov:skip=CKV_AWS_150: Fixture. Must be destroyable without manual steps.
  #checkov:skip=CKV_AWS_152: Fixture. One subnet, one target.
  name               = "${local.name}-nlb"
  internal           = true
  load_balancer_type = "network"
  subnets            = [local.app_subnet_ids[0]]
  security_groups    = [aws_security_group.lb.id]

  access_logs {
    bucket  = aws_s3_bucket.elb_logs.id
    prefix  = "nlb"
    enabled = true
  }

  depends_on = [aws_s3_bucket_policy.elb_logs]
}

# The target never answers. The TLS handshake ends at the load balancer, and
# a group with only unhealthy targets still accepts connections.
resource "aws_lb_target_group" "nlb" {
  #checkov:skip=CKV_AWS_378: Fixture. TCP to a target that never answers; TLS ends at the listener.
  name     = "${local.name}-nlb"
  port     = 443
  protocol = "TCP"
  vpc_id   = data.aws_vpc.this.id
}

resource "aws_lb_target_group_attachment" "nlb" {
  target_group_arn = aws_lb_target_group.nlb.arn
  target_id        = aws_instance.node.id
}

resource "aws_lb_listener" "nlb" {
  load_balancer_arn = aws_lb.nlb.arn
  port              = 443
  protocol          = "TLS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04"
  certificate_arn   = aws_acm_certificate.lb.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.nlb.arn
  }
}

# --- Load balancer log bucket -------------------------------------------------------

resource "aws_s3_bucket" "elb_logs" {
  #checkov:skip=CKV_AWS_18: Fixture. Lives for one proof run.
  #checkov:skip=CKV_AWS_21: Fixture. Lives for one proof run.
  #checkov:skip=CKV_AWS_144: Fixture. Lives for one proof run.
  #checkov:skip=CKV_AWS_145: ALB log delivery supports only SSE-S3.
  #checkov:skip=CKV2_AWS_61: Fixture. Lives for one proof run.
  #checkov:skip=CKV2_AWS_62: Fixture. Lives for one proof run.
  bucket        = "${local.name}-elb-logs-${var.dev_account_id}"
  force_destroy = true
}

# ALB log delivery supports only SSE-S3, not a customer managed key.
#trivy:ignore:AVD-AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "elb_logs" {
  bucket = aws_s3_bucket.elb_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "elb_logs" {
  bucket                  = aws_s3_bucket.elb_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Service principals, not the region's ELB account: the test org's resource
# control policy denies S3 to principals outside the organization, except
# AWS services.
resource "aws_s3_bucket_policy" "elb_logs" {
  bucket = aws_s3_bucket.elb_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AlbConnectionLogs"
        Effect    = "Allow"
        Principal = { Service = "logdelivery.elasticloadbalancing.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.elb_logs.arn}/alb/AWSLogs/${var.dev_account_id}/*"
      },
      {
        Sid       = "NlbAccessLogs"
        Effect    = "Allow"
        Principal = { Service = "delivery.logs.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.elb_logs.arn}/nlb/AWSLogs/${var.dev_account_id}/*"
        Condition = { StringEquals = { "aws:SourceAccount" = var.dev_account_id } }
      },
      {
        Sid       = "NlbAccessLogsAclCheck"
        Effect    = "Allow"
        Principal = { Service = "delivery.logs.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.elb_logs.arn
        Condition = { StringEquals = { "aws:SourceAccount" = var.dev_account_id } }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.elb_logs.arn, "${aws_s3_bucket.elb_logs.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.elb_logs]
}

# --- Module under test: weak-tls-traffic-detector, ELB source -----------------------

# The detector imports its findings here. No standards, so no control checks run.
resource "aws_securityhub_account" "dev" {
  enable_default_standards = false
}

module "weak_tls" {
  source                          = "../../../modules/weak-tls-traffic-detector"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  name_prefix                     = "${local.name}-weak-tls"
  cloudtrail_log_group_name       = "${local.base}-auditors-trail-logs"
  elb_log_bucket                  = aws_s3_bucket.elb_logs.id
  elb_log_prefixes                = ["alb", "nlb"]
  reserved_concurrent_executions  = -1

  # Left off (rule DISABLED): probe.py invokes it by hand.
  enabled = false
}

# --- Client Lambda --------------------------------------------------------------------

data "archive_file" "client" {
  type        = "zip"
  source_file = "${path.module}/client.py"
  output_path = "${path.module}/.client.zip"
}

resource "aws_cloudwatch_log_group" "client" {
  #checkov:skip=CKV_AWS_158: Fixture. Holds a few Lambda log lines for one proof run.
  #checkov:skip=CKV_AWS_338: Fixture. One-day retention for a stack that lives a few hours.
  name              = "/aws/lambda/${local.name}-client"
  retention_in_days = 1
}

resource "aws_iam_role" "client" {
  name = "${local.name}-client"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "client" {
  role       = aws_iam_role.client.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

resource "aws_lambda_function" "client" {
  #checkov:skip=CKV_AWS_50: Fixture. Invoked by the probe only.
  #checkov:skip=CKV_AWS_115: Fixture. Invoked by the probe only.
  #checkov:skip=CKV_AWS_116: Fixture. Invoked synchronously by the probe, which reads the result.
  #checkov:skip=CKV_AWS_173: Fixture. The only variables are load balancer names.
  #checkov:skip=CKV_AWS_272: Fixture. Code is built from this repository at plan time.
  function_name    = "${local.name}-client"
  role             = aws_iam_role.client.arn
  runtime          = "python3.12"
  handler          = "client.handler"
  filename         = data.archive_file.client.output_path
  source_code_hash = data.archive_file.client.output_base64sha256
  timeout          = 180
  memory_size      = 512

  vpc_config {
    subnet_ids         = [local.app_subnet_ids[0]]
    security_group_ids = [aws_security_group.client.id]
  }

  environment {
    variables = { ALB_HOST = aws_lb.alb.dns_name, NLB_HOST = aws_lb.nlb.dns_name }
  }

  depends_on = [aws_iam_role_policy_attachment.client, aws_cloudwatch_log_group.client]
}

# --- ECS task on the hardened cluster ---------------------------------------------------

data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "execution" {
  name               = "${local.name}-task-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role" "task" {
  name               = "${local.name}-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

# What ECS Exec needs on a cluster with a CMK and a CloudWatch log group.
resource "aws_iam_role_policy" "task" {
  #checkov:skip=CKV_AWS_290: Fixture. The ssmmessages and DescribeLogGroups actions have no resource type.
  #checkov:skip=CKV_AWS_355: Fixture. Same reason.
  name = "ecs-exec"
  role = aws_iam_role.task.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:DescribeLogGroups",
          "ssmmessages:CreateControlChannel",
          "ssmmessages:CreateDataChannel",
          "ssmmessages:OpenControlChannel",
          "ssmmessages:OpenDataChannel",
        ]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:DescribeLogStreams", "logs:PutLogEvents"]
        Resource = "${data.aws_cloudwatch_log_group.ecs.arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = "kms:Decrypt"
        Resource = data.aws_cloudwatch_log_group.ecs.kms_key_id
      },
    ]
  })
}

resource "aws_ecs_task_definition" "proof" {
  #checkov:skip=CKV_AWS_336: Fixture. ECS Exec writes to the container's root filesystem.
  family                   = "${local.name}-task"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn

  container_definitions = jsonencode([{
    name      = "proof"
    image     = "${data.aws_ecr_repository.hardened.repository_url}:v1"
    essential = true
    # ECS Exec logging needs the "script" command, which the base image lacks.
    # The image points at a public CDN; the same repositories are in S3, which
    # the VPC reaches through its gateway endpoint.
    command = ["/bin/sh", "-c", join(" ", [
      "grep PRETTY_NAME /etc/os-release;",
      "sed -i 's#https://cdn.amazonlinux.com/al2023/#https://al2023-repos-${local.region}-de612dc2.s3.${local.region}.amazonaws.com/#' /etc/yum.repos.d/*.repo;",
      "dnf -y -q install util-linux && echo PROOF-READY;",
      "sleep 3600",
    ])]
    linuxParameters = { initProcessEnabled = true }
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = data.aws_cloudwatch_log_group.ecs.name
        "awslogs-region"        = local.region
        "awslogs-stream-prefix" = "proof"
      }
    }
  }])

  # ECS rejects a role IAM created seconds ago with an iam:PassRole error
  # (seen in the first apply). The load balancer takes minutes, which is enough.
  # shortcut: ordering, not a guarantee; if a first apply still fails here, apply again.
  depends_on = [
    aws_iam_role_policy.task,
    aws_iam_role_policy_attachment.execution,
    aws_lb.nlb,
  ]
}

# --- One node, months behind on patches, in the patch group -------------------------------

data "aws_ami" "old_al2023" {
  owners             = ["amazon"]
  include_deprecated = true

  filter {
    name   = "name"
    values = [var.node_ami_name]
  }
}

resource "aws_iam_role" "node" {
  name = "${local.name}-node"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "node_ssm" {
  role       = aws_iam_role.node.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy_attachment" "node_patch_logs" {
  role       = aws_iam_role.node.name
  policy_arn = data.aws_iam_policy.patch_log_writer.arn
}

resource "aws_iam_instance_profile" "node" {
  name = "${local.name}-node"
  role = aws_iam_role.node.name
}

resource "aws_instance" "node" {
  ami                    = data.aws_ami.old_al2023.id
  instance_type          = "t3.small"
  subnet_id              = local.app_subnet_ids[0]
  iam_instance_profile   = aws_iam_instance_profile.node.name
  vpc_security_group_ids = [aws_security_group.client.id]
  monitoring             = true
  ebs_optimized          = true

  # AL2023 locks its repositories to the AMI's release; without this the node
  # sees no newer packages and nothing is ever missing.
  user_data = <<-SH
    #!/bin/sh
    echo latest > /etc/dnf/vars/releasever
  SH

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }

  root_block_device {
    encrypted = true
  }

  tags = {
    Name       = "${local.name}-node"
    PatchGroup = "FedRAMPCompliance"
  }

  depends_on = [
    aws_iam_role_policy_attachment.node_patch_logs,
    aws_iam_role_policy_attachment.node_ssm,
  ]
}

# --- What probe.py reads ------------------------------------------------------------------

output "probe" {
  description = "Names and IDs probe.py needs."
  value = {
    region              = local.region
    dev_account_id      = var.dev_account_id
    client_function     = aws_lambda_function.client.function_name
    alb_id              = aws_lb.alb.arn_suffix
    nlb_id              = aws_lb.nlb.arn_suffix
    tls_lambda          = module.weak_tls.lambda_function_arn
    waf_log_group       = "aws-waf-logs-${local.base}"
    ecr_repository      = data.aws_ecr_repository.hardened.name
    ecs_cluster         = data.aws_ecs_cluster.hardened.arn
    ecs_log_group       = data.aws_cloudwatch_log_group.ecs.name
    task_definition     = aws_ecs_task_definition.proof.arn
    task_subnet_id      = local.app_subnet_ids[0]
    task_security_group = aws_security_group.client.id
    node_id             = aws_instance.node.id
    patch_logs_bucket   = "${local.base}-fedramp-ssm-patch-logs-${var.dev_account_id}"
    incident_queue_url  = data.aws_sqs_queue.incident_capture.url
  }
}
