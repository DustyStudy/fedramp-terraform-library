locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

# Customer-Managed KMS Key for ECR Image Encryption (FedRAMP SC-13/SC-28)
#
# Push and pull principals need no KMS permissions: ECR adds grants to this key
# when the repository is created and uses them to encrypt and decrypt layers
# (AWS ECR user guide, "Encryption at rest"). The role that creates or deletes
# the repository (the one running Terraform) needs kms:CreateGrant,
# kms:RetireGrant and kms:DescribeKey; the account-root statement below lets
# its IAM policy grant them.
data "aws_iam_policy_document" "ecr_kms" {
  #checkov:skip=CKV_AWS_109:KMS administrative operations require root account wildcard
  #checkov:skip=CKV_AWS_111:KMS key management requires constrained write access
  #checkov:skip=CKV_AWS_356:KMS key policies require wildcard resource within the key definition itself
  statement {
    sid    = "AllowRootAccountAdmin"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
    actions   = ["kms:*"]
    resources = ["*"]
  }
}

resource "aws_kms_key" "ecr" {
  description             = "KMS CMK for FedRAMP ECR Image Repository Encryption"
  deletion_window_in_days = var.kms_key_deletion_window_in_days
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.ecr_kms.json
}

resource "aws_ecr_repository" "this" {
  name                 = var.repository_name
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.ecr.arn
  }
}

resource "aws_ecr_lifecycle_policy" "this" {
  repository = aws_ecr_repository.this.name

  policy = jsonencode({
    rules = concat([
      {
        rulePriority = 1
        description  = "Expire untagged images older than 14 days"
        selection = {
          tagStatus   = "untagged"
          countType   = "sinceImagePushed"
          countUnit   = "days"
          countNumber = 14
        }
        action = {
          type = "expire"
        }
      }
      ], [
      # One rule per prefix: a single tagPrefixList only selects images that
      # carry a tag for every prefix in the list.
      for i, prefix in ["v", "prod", "release"] : {
        rulePriority = i + 2
        description  = "Retain max 30 images tagged ${prefix}*"
        selection = {
          tagStatus     = "tagged"
          tagPrefixList = [prefix]
          countType     = "imageCountMoreThan"
          countNumber   = 30
        }
        action = {
          type = "expire"
        }
      }
    ])
  })
}
