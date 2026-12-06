# What the modules should report, and the stale-account member role.

# --- secret-access-burst-detector ----------------------------------------------

resource "aws_secretsmanager_secret" "probe" {
  #checkov:skip=CKV_AWS_149: Fixture. Holds a constant that is not a secret; a CMK would mean giving the actor role kms:Decrypt.
  #checkov:skip=CKV2_AWS_57: Fixture. Lives for one proof run.
  name                    = "${local.name}-burst-probe"
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "probe" {
  secret_id     = aws_secretsmanager_secret.probe.id
  secret_string = "not-a-secret"
}

# Assumable from this account only. Its one permission is the read below, so
# every other call probe.py makes with it is denied.
resource "aws_iam_role" "burst_actor" {
  name = "${local.name}-burst-actor"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = local.root_arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "burst_actor" {
  name = "${local.name}-burst-actor"
  role = aws_iam_role.burst_actor.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "secretsmanager:GetSecretValue"
      Resource = aws_secretsmanager_secret.probe.arn
    }]
  })
}

# --- trust-policy-auditor --------------------------------------------------------
# Neither role has a permission policy: only their trust policies matter.

# Trusts another account with no sts:ExternalId condition. The auditor reports
# this only for accounts outside the organization, and only when it can list
# the organization's accounts (see README.md).
resource "aws_iam_role" "tpa_cross_account" {
  name = "${local.name}-tpa-cross-account"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:${local.partition}:iam::${var.cross_account_fixture_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# An OIDC provider for an issuer that cannot resolve (.invalid, RFC 2606).
# With a thumbprint given, IAM stores the provider without contacting the
# issuer, so nobody can ever get a token from it.
# GovCloud IAM rejected a made-up issuer (.invalid) with InvalidInput on
# 2026-12-06, so the fixture uses the issuer of the member-network stack's
# proof EKS cluster: only the owner's AccountAdmin role can mint its tokens.
data "aws_eks_cluster" "proof" {
  name = "ftlgov-eks"
}

resource "aws_iam_openid_connect_provider" "fake" {
  url             = data.aws_eks_cluster.proof.identity[0].oidc[0].issuer
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["0000000000000000000000000000000000000000"]
}

# Trusts the provider with no aud or sub condition: the auditor's HIGH
# oidc-trust finding.
resource "aws_iam_role" "tpa_oidc" {
  name = "${local.name}-tpa-oidc-no-conditions"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.fake.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
    }]
  })
}

# --- stale-account-detector member role ----------------------------------------
# The role the management stack's detector assumes in dev. It trusts the
# management account, limited to the detector's Lambda role by name, so this
# stack and the management stack can be applied in either order.

resource "aws_iam_role" "stale_read" {
  name = var.stale_member_role_name

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "arn:${local.partition}:iam::${var.management_account_id}:root" }
      Condition = {
        ArnEquals = { "aws:PrincipalArn" = "arn:${local.partition}:iam::${var.management_account_id}:role/${var.stale_detector_role_name}" }
      }
    }]
  })
}

# The same actions as the module's member_role_policy_json output
# (modules/stale-account-detector/main.tf, local.member_read_actions).
resource "aws_iam_role_policy" "stale_read" {
  #checkov:skip=CKV_AWS_355: Account-wide list and report actions that do not support resource-level permissions.
  name = "stale-access-read"
  role = aws_iam_role.stale_read.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "StaleAccessRead"
      Effect = "Allow"
      Action = [
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "iam:GetRole",
        "iam:ListRoles",
        "iam:ListUserTags",
      ]
      Resource = "*"
    }]
  })
}
