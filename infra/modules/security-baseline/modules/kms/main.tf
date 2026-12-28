# Una CMK por servicio: comprometer el uso de una no abre los datos de las demás.

locals {
  account_root = "arn:${var.partition}:iam::${var.account_id}:root"
  logs_arn     = "arn:${var.partition}:logs:*:${var.account_id}:*"

  # Servicios AWS autorizados por clave, siempre acotados a esta cuenta.
  service_grants = {
    rds     = []
    s3      = []
    ecs     = []
    secrets = []
    cache   = []
    logs = [
      { service = "cloudtrail.amazonaws.com", actions = ["kms:GenerateDataKey*", "kms:DescribeKey", "kms:Decrypt"] },
      { service = "config.amazonaws.com", actions = ["kms:GenerateDataKey*", "kms:Decrypt"] },
      { service = "delivery.logs.amazonaws.com", actions = ["kms:GenerateDataKey*", "kms:Decrypt", "kms:DescribeKey"] },
    ]
    events = [
      { service = "cloudwatch.amazonaws.com", actions = ["kms:GenerateDataKey*", "kms:Decrypt"] },
      { service = "events.amazonaws.com", actions = ["kms:GenerateDataKey*", "kms:Decrypt"] },
    ]
  }
}

resource "aws_kms_key" "this" {
  for_each = local.service_grants

  description             = "${var.name_prefix} ${each.key}"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = var.ephemeral ? 7 : 30

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{
        # Delega la autorización en IAM. El principal es la cuenta, nunca "*".
        Sid       = "AccountIamDelegation"
        Effect    = "Allow"
        Principal = { AWS = local.account_root }
        Action    = "kms:*"
        Resource  = "*"
      }],
      [for g in each.value : {
        Sid       = replace(title(split(".", g.service)[0]), "-", "")
        Effect    = "Allow"
        Principal = { Service = g.service }
        Action    = g.actions
        Resource  = "*"
        # EventBridge no garantiza claves de condición al publicar en SNS.
        Condition = g.service == "events.amazonaws.com" ? {} : { StringEquals = { "aws:SourceAccount" = var.account_id } }
      }],
      # CloudWatch Logs no envía aws:SourceAccount: se acota por contexto de cifrado.
      each.key == "logs" ? [{
        Sid       = "CloudWatchLogs"
        Effect    = "Allow"
        Principal = { Service = "logs.amazonaws.com" }
        Action    = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
        Resource  = "*"
        Condition = { ArnLike = { "kms:EncryptionContext:aws:logs:arn" = local.logs_arn } }
      }] : []
    )
  })
}

resource "aws_kms_alias" "this" {
  for_each = aws_kms_key.this

  name          = "alias/${var.name_prefix}-${each.key}"
  target_key_id = each.value.key_id
}
