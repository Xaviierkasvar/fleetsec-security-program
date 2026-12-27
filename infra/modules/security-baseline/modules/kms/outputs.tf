output "key_arns" {
  description = "ARN de cada CMK por servicio."
  value       = { for k, v in aws_kms_key.this : k => v.arn }
}
