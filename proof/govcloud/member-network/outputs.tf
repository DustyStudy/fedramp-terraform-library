# What probe.py reads: terraform output -json probe > probe-inputs.json

output "probe" {
  description = "Names and IDs probe.py needs."
  value = {
    region                  = local.region
    dev_account_id          = var.dev_account_id
    vpc_id                  = module.vpc.vpc_id
    vpc_cidr                = local.vpc_cidr
    app_subnet_cidrs        = local.app_cidrs
    database_port           = 5432
    application_subnet_ids  = module.vpc.application_subnet_ids
    database_subnet_ids     = module.vpc.database_subnet_ids
    endpoint_subnet_ids     = [module.vpc.application_subnet_ids[0]]
    dns_firewall_rule_group = module.vpc.dns_firewall_rule_group_id
    flow_log_group          = "/aws/vpc-flow-logs/${local.name}"
    endpoint_sg_id          = module.endpoints.endpoint_security_group_id
    fips_endpoint_ids       = module.endpoints.fips_endpoint_ids
    standard_endpoint_ids   = module.endpoints.standard_endpoint_ids
    eks_cluster_name        = "${local.name}-eks"
    eks_cluster_arn         = module.eks.cluster_arn
    eks_log_group           = "/aws/eks/${local.name}-eks/cluster"
    rds_identifier          = "${local.name}-postgres"
    rds_arn                 = module.rds.db_instance_arn
    rds_parameter_group     = "${local.name}-postgres-pg"
    rds_secret_arn          = module.rds.master_user_secret_arn
    rds_log_groups          = ["/aws/rds/instance/${local.name}-postgres/postgresql", "/aws/rds/instance/${local.name}-postgres/upgrade"]
    rds_final_snapshot      = "${local.name}-postgres-final-snapshot"
    net_probe_function      = aws_lambda_function.net_probe.function_name
    net_probe_sg_id         = aws_security_group.net_probe.id
  }
}
