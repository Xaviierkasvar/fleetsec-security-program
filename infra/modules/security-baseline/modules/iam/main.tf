resource "aws_iam_account_password_policy" "this" {
  minimum_password_length        = 14
  max_password_age               = 90
  password_reuse_prevention      = 24
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
}

resource "aws_accessanalyzer_analyzer" "account" {
  for_each = var.enable_access_analyzer ? var.regions : []

  region        = each.value
  analyzer_name = "${var.name_prefix}-external-access"
  type          = "ACCOUNT"
}

# IMDSv2 por defecto: cierra el paso SSRF -> credenciales del rol de la instancia.
resource "aws_ec2_instance_metadata_defaults" "this" {
  for_each = var.regions

  region                      = each.value
  http_endpoint               = "enabled"
  http_tokens                 = "required"
  http_put_response_hop_limit = 1
}

resource "aws_ebs_encryption_by_default" "this" {
  for_each = var.regions

  region  = each.value
  enabled = true
}

# SCP: se aplica desde la cuenta de administración de la organización.
# Bloquea la familia completa de acciones antiforenses, no solo DeleteTrail.
resource "aws_organizations_policy" "guardrails" {
  count = var.create_scp ? 1 : 0

  name        = "${var.name_prefix}-guardrails"
  description = "Protege registro, detección y metadatos de instancia"
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ProtectLoggingAndDetection"
        Effect = "Deny"
        Action = [
          "cloudtrail:DeleteTrail",
          "cloudtrail:StopLogging",
          "cloudtrail:UpdateTrail",
          "cloudtrail:PutEventSelectors",
          "config:DeleteConfigurationRecorder",
          "config:DeleteDeliveryChannel",
          "config:StopConfigurationRecorder",
          "guardduty:DeleteDetector",
          "guardduty:DisassociateFromAdministratorAccount",
          "guardduty:UpdateDetector",
          "securityhub:DisableSecurityHub",
          "ec2:DeleteFlowLogs",
          "kms:DisableKeyRotation",
          "kms:ScheduleKeyDeletion",
        ]
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = var.security_admin_role_arns } }
      },
      {
        Sid       = "DenyRootUser"
        Effect    = "Deny"
        Action    = "*"
        Resource  = "*"
        Condition = { StringLike = { "aws:PrincipalArn" = "arn:${var.partition}:iam::*:root" } }
      },
      {
        # Impide repetir AttachUserPolicy + AdministratorAccess del incidente.
        Sid      = "DenyAdminPolicyAttachment"
        Effect   = "Deny"
        Action   = ["iam:AttachUserPolicy", "iam:AttachGroupPolicy", "iam:AttachRolePolicy"]
        Resource = "*"
        Condition = {
          ArnEquals  = { "iam:PolicyARN" = "arn:${var.partition}:iam::aws:policy/AdministratorAccess" }
          ArnNotLike = { "aws:PrincipalArn" = var.security_admin_role_arns }
        }
      },
      {
        Sid       = "RequireImdsV2"
        Effect    = "Deny"
        Action    = "ec2:RunInstances"
        Resource  = "arn:${var.partition}:ec2:*:*:instance/*"
        Condition = { StringNotEquals = { "ec2:MetadataHttpTokens" = "required" } }
      },
    ]
  })
}

resource "aws_organizations_policy_attachment" "guardrails" {
  for_each = var.create_scp ? var.scp_target_ids : []

  policy_id = aws_organizations_policy.guardrails[0].id
  target_id = each.value
}
