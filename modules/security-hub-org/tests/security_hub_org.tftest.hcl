# Plan-only tests. Dummy credentials keep the real AWS provider from calling AWS.

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

override_data {
  target = data.aws_caller_identity.current
  values = {
    account_id = "123456789012"
  }
}

run "enables_default_standards_and_org_enrollment" {
  command = plan

  assert {
    condition     = aws_securityhub_account.this.enable_default_standards
    error_message = "Security Hub must enable its default standards (CA-7, RA-5)."
  }

  assert {
    condition     = aws_securityhub_organization_configuration.this.auto_enable && aws_securityhub_organization_configuration.this.auto_enable_standards == "DEFAULT"
    error_message = "New member accounts must be enrolled with the default standards."
  }
}

run "standards_auto_enable_can_be_turned_off" {
  command = plan

  variables {
    auto_enable_standards = false
  }

  assert {
    condition     = aws_securityhub_organization_configuration.this.auto_enable_standards == "NONE"
    error_message = "auto_enable_standards = false must map to NONE."
  }
}

run "subscribes_to_nist_800_53_in_the_current_partition" {
  command = plan

  assert {
    condition     = aws_securityhub_standards_subscription.nist_800_53[0].standards_arn == "arn:${data.aws_partition.current.partition}:securityhub:us-east-1::standards/nist-800-53/v/5.0.0"
    error_message = "FedRAMP builds on NIST SP 800-53 Rev5; the standard must be subscribed."
  }

  assert {
    condition     = length(aws_securityhub_finding_aggregator.this) == 0
    error_message = "The finding aggregator must be opt-in: only one region may hold it."
  }
}

run "aggregator_links_all_regions" {
  command = plan

  variables {
    enable_finding_aggregator = true
  }

  assert {
    condition     = aws_securityhub_finding_aggregator.this[0].linking_mode == "ALL_REGIONS"
    error_message = "The aggregator must collect findings from every region."
  }
}

run "accepts_the_delegated_admin_account" {
  command = plan

  variables {
    delegated_admin_account_id = "123456789012"
  }
}

run "rejects_running_outside_the_delegated_admin_account" {
  command = plan

  variables {
    delegated_admin_account_id = "999999999999"
  }

  expect_failures = [aws_securityhub_organization_configuration.this]
}

run "nist_800_53_only_without_default_standards" {
  command = plan

  variables {
    enable_default_standards = false
    auto_enable_standards    = false
  }

  assert {
    condition     = !aws_securityhub_account.this.enable_default_standards
    error_message = "enable_default_standards = false must not subscribe the default standards."
  }

  assert {
    condition     = length(aws_securityhub_standards_subscription.nist_800_53) == 1 && aws_securityhub_organization_configuration.this.auto_enable_standards == "NONE"
    error_message = "NIST SP 800-53 Rev5 must be the only standard subscribed, and none auto-enabled for members."
  }
}

run "local_configuration_type" {
  command = plan

  variables {
    organization_configuration_type = "LOCAL"
  }

  assert {
    condition     = aws_securityhub_organization_configuration.this.organization_configuration[0].configuration_type == "LOCAL" && aws_securityhub_organization_configuration.this.auto_enable
    error_message = "LOCAL must be set explicitly and keep member auto-enable on."
  }
}

run "central_configuration_turns_auto_enable_off" {
  command = plan

  variables {
    organization_configuration_type = "CENTRAL"
    enable_finding_aggregator       = true
  }

  assert {
    condition = (
      aws_securityhub_organization_configuration.this.organization_configuration[0].configuration_type == "CENTRAL" &&
      !aws_securityhub_organization_configuration.this.auto_enable &&
      aws_securityhub_organization_configuration.this.auto_enable_standards == "NONE"
    )
    error_message = "CENTRAL must turn auto-enable and auto-enabled standards off, as Security Hub requires."
  }
}

run "rejects_unknown_configuration_type" {
  command = plan

  variables {
    organization_configuration_type = "GLOBAL"
  }

  expect_failures = [var.organization_configuration_type]
}

run "govcloud_partition_standards_arn" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = {
      partition = "aws-us-gov"
    }
  }

  override_data {
    target = data.aws_region.current
    values = {
      region = "us-gov-west-1"
    }
  }

  assert {
    condition     = aws_securityhub_standards_subscription.nist_800_53[0].standards_arn == "arn:aws-us-gov:securityhub:us-gov-west-1::standards/nist-800-53/v/5.0.0"
    error_message = "The NIST 800-53 standards ARN must use the GovCloud partition and region."
  }
}
