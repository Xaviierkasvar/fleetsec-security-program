output "target_group_arn" {
  description = "Disponible cuando el listener ya enruta hacia él."
  value       = aws_lb_target_group.app.arn

  depends_on = [aws_lb_listener_rule.from_cloudfront]
}

output "cloudfront_domain_name" {
  value = aws_cloudfront_distribution.this.domain_name
}
