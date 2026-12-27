output "bucket_ids" {
  value = { for k, b in aws_s3_bucket.this : k => b.id }

  # Quien escribe en un bucket debe esperar a que exista su política.
  depends_on = [aws_s3_bucket_policy.this]
}

output "bucket_arns" {
  value = local.bucket_arns

  depends_on = [aws_s3_bucket_policy.this]
}
