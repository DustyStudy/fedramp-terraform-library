output "endpoint_security_group_id" {
  value = aws_security_group.endpoints.id
}

output "fips_endpoint_ids" {
  description = "IDs of the -fips interface endpoints (fips_endpoint_services), keyed by service name"
  value       = { for k, v in aws_vpc_endpoint.fips_services : k => v.id }
}

output "standard_endpoint_ids" {
  description = "IDs of the ordinary (non -fips) interface endpoints (standard_endpoint_services), keyed by service name. A service can also have a -fips endpoint in fips_endpoint_ids."
  value       = { for k, v in aws_vpc_endpoint.standard_services : k => v.id }
}
