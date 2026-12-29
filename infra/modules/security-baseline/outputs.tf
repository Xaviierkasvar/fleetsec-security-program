output "vpc_id" {
  description = "VPC creada."
  value       = module.network.vpc_id
}

output "evidence_bucket" {
  description = "Bucket de evidencias con Object Lock COMPLIANCE."
  value       = module.storage.bucket_ids["evidence"]
}

output "trail_arn" {
  description = "Trail multirregión."
  value       = module.logging.trail_arn
}

output "alerts_topic_arn" {
  description = "Topic SNS de alertas de seguridad."
  value       = module.logging.alerts_topic_arn
}

output "cloudfront_domain_name" {
  description = "Destino del registro DNS público."
  value       = module.edge.cloudfront_domain_name
}

output "alb_dns_name" {
  description = "Nombre del ALB. Es la entrada cuando no hay CloudFront."
  value       = module.edge.alb_dns_name
}

output "ecr_repository_url" {
  description = "Repositorio de la imagen de la API."
  value       = module.compute.repository_url
}

output "migration" {
  description = "Datos para lanzar la tarea migrator con aws ecs run-task."
  value = {
    cluster         = module.compute.cluster_name
    task_definition = module.compute.task_definition_arns["migrator"]
    log_group       = module.compute.log_group_names["migrator"]
    subnets         = module.network.subnet_ids["app"]
    security_groups = [module.network.security_group_ids["app"]]
  }
}

output "scp_target_ids" {
  description = "OU o cuentas con la SCP adjunta. Vacío: la SCP existe pero no protege nada."
  value       = module.iam.scp_target_ids
}
