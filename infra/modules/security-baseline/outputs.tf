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
