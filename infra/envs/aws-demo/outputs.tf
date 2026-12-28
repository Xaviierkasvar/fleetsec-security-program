output "alb_dns_name" {
  value = module.security_baseline.alb_dns_name
}

output "domain_name" {
  description = "Nombre del certificado. Se usa con curl --connect-to, no existe en DNS."
  value       = local.domain_name
}

output "ecr_repository_url" {
  value = module.security_baseline.ecr_repository_url
}

output "migration" {
  value = module.security_baseline.migration
}

# El plan no resuelve las listas de subredes: el cálculo de costo las toma de aquí.
output "billable_zones" {
  value = {
    alb                 = length(local.zones)
    interface_endpoints = 1
  }
}
