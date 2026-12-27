output "url_secret_arn" {
  value = aws_secretsmanager_secret.url.arn

  # La tarea no debe arrancar antes de que el secreto tenga valor.
  depends_on = [aws_secretsmanager_secret_version.url]
}
