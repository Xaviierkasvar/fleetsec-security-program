output "scp_target_ids" {
  value = [for a in aws_organizations_policy_attachment.guardrails : a.target_id]
}
