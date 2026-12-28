output "target_group_arn" {
  description = "Disponible cuando el listener ya enruta hacia él."
  value       = aws_lb_target_group.app.arn

  depends_on = [aws_lb_listener_rule.from_cloudfront, aws_lb_listener_rule.direct]
}

output "cloudfront_domain_name" {
  value = one(aws_cloudfront_distribution.this[*].domain_name)
}

output "alb_dns_name" {
  value = aws_lb.this.dns_name
}
