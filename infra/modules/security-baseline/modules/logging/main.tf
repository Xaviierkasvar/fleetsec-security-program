# --- Canal único de alertas ---

resource "aws_sns_topic" "alerts" {
  name              = "${var.name_prefix}-security-alerts"
  kms_master_key_id = var.kms_key_arns.events
}

resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "CloudWatchAlarms"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = { StringEquals = { "aws:SourceAccount" = var.account_id } }
      },
      {
        Sid       = "EventBridge"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
      },
    ]
  })
}

resource "aws_sns_topic_subscription" "email" {
  for_each = var.alert_emails

  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = each.value
}

# --- CloudTrail ---

resource "aws_cloudwatch_log_group" "trail" {
  name              = "/${var.name_prefix}/cloudtrail"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arns.logs
}

resource "aws_iam_role" "trail" {
  name = "${var.name_prefix}-cloudtrail"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = var.account_id } }
    }]
  })
}

resource "aws_iam_role_policy" "trail" {
  name = "write-trail"
  role = aws_iam_role.trail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.trail.arn}:*"
    }]
  })
}

resource "aws_cloudtrail" "this" {
  #checkov:skip=CKV_AWS_252:SNS por cada archivo entregado genera ruido. Las alertas salen de los metric filters
  name                          = var.trail_name
  s3_bucket_name                = var.evidence_bucket_id
  s3_key_prefix                 = "cloudtrail"
  is_multi_region_trail         = var.multi_region
  include_global_service_events = true
  enable_log_file_validation    = true
  enable_logging                = true
  kms_key_id                    = var.kms_key_arns.logs
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.trail.arn

  advanced_event_selector {
    name = "Eventos de gestion"
    field_selector {
      field  = "eventCategory"
      equals = ["Management"]
    }
  }

  # Sin eventos de datos, los 387 GetObject del incidente no quedarían registrados.
  advanced_event_selector {
    name = "Objetos del bucket de datos"
    field_selector {
      field  = "eventCategory"
      equals = ["Data"]
    }
    field_selector {
      field  = "resources.type"
      equals = ["AWS::S3::Object"]
    }
    field_selector {
      field       = "resources.ARN"
      starts_with = ["${var.data_bucket_arn}/"]
    }
  }

  depends_on = [aws_iam_role_policy.trail]
}

# --- Metric filters y alarmas ---

locals {
  detections = {
    root-usage = {
      description = "Uso o inicio de sesión de la cuenta root"
      threshold   = 1
      pattern     = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
    }
    iam-changes = {
      description = "Cambio de políticas o credenciales IAM"
      threshold   = 1
      pattern = format("{ ($.eventSource = \"iam.amazonaws.com\") && (%s) }", join(" || ", [
        for e in [
          "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
          "DetachUserPolicy", "DetachRolePolicy", "DetachGroupPolicy",
          "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy",
          "DeleteUserPolicy", "DeleteRolePolicy", "DeleteGroupPolicy",
          "CreatePolicy", "DeletePolicy", "CreatePolicyVersion", "DeletePolicyVersion",
          "CreateLoginProfile", "UpdateLoginProfile", "CreateAccessKey", "UpdateAssumeRolePolicy",
        ] : "($.eventName = \"${e}\")"
      ]))
    }
    security-group-changes = {
      description = "Cambio de security groups"
      threshold   = 1
      pattern = format("{ %s }", join(" || ", [
        for e in [
          "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress",
          "RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress",
          "ModifySecurityGroupRules", "CreateSecurityGroup", "DeleteSecurityGroup",
        ] : "($.eventName = \"${e}\")"
      ]))
    }
    kms-tampering = {
      description = "Rotación desactivada, clave desactivada o borrado programado de CMK"
      threshold   = 1
      pattern     = "{ ($.eventSource = \"kms.amazonaws.com\") && (($.eventName = \"DisableKeyRotation\") || ($.eventName = \"DisableKey\") || ($.eventName = \"ScheduleKeyDeletion\")) }"
    }
    trail-tampering = {
      # Incluye los intentos denegados: el DeleteTrail del incidente lo fue.
      description = "Intento de alterar CloudTrail, permitido o denegado"
      threshold   = 1
      pattern     = "{ ($.eventSource = \"cloudtrail.amazonaws.com\") && (($.eventName = \"DeleteTrail\") || ($.eventName = \"StopLogging\") || ($.eventName = \"UpdateTrail\") || ($.eventName = \"PutEventSelectors\")) }"
    }
    # Resto de la sección 4 de CIS v1.4
    unauthorized-calls = {
      description = "Llamadas denegadas a la API"
      threshold   = 10
      pattern     = "{ ($.errorCode = \"*UnauthorizedOperation\") || ($.errorCode = \"AccessDenied*\") }"
    }
    console-without-mfa = {
      description = "Inicio de sesión en consola sin MFA"
      threshold   = 1
      pattern     = "{ ($.eventName = \"ConsoleLogin\") && ($.additionalEventData.MFAUsed != \"Yes\") && ($.userIdentity.type = \"IAMUser\") && ($.responseElements.ConsoleLogin = \"Success\") }"
    }
    console-failures = {
      description = "Fallos de autenticación en consola"
      threshold   = 5
      pattern     = "{ ($.eventName = \"ConsoleLogin\") && ($.errorMessage = \"Failed authentication\") }"
    }
    s3-policy-changes = {
      description = "Cambio de política o exposición de buckets"
      threshold   = 1
      pattern     = "{ ($.eventName = \"PutBucketAcl\") || ($.eventName = \"PutBucketPolicy\") || ($.eventName = \"PutBucketCors\") || ($.eventName = \"PutBucketLifecycle\") || ($.eventName = \"PutBucketReplication\") || ($.eventName = \"PutBucketPublicAccessBlock\") || ($.eventName = \"DeleteBucketPolicy\") || ($.eventName = \"DeleteBucketCors\") || ($.eventName = \"DeleteBucketLifecycle\") || ($.eventName = \"DeleteBucketReplication\") }"
    }
    config-changes = {
      description = "Cambio en AWS Config"
      threshold   = 1
      pattern     = "{ ($.eventName = \"StopConfigurationRecorder\") || ($.eventName = \"DeleteDeliveryChannel\") || ($.eventName = \"PutDeliveryChannel\") || ($.eventName = \"PutConfigurationRecorder\") }"
    }
    nacl-changes = {
      description = "Cambio de NACL"
      threshold   = 1
      pattern     = "{ ($.eventName = \"CreateNetworkAcl\") || ($.eventName = \"CreateNetworkAclEntry\") || ($.eventName = \"DeleteNetworkAcl\") || ($.eventName = \"DeleteNetworkAclEntry\") || ($.eventName = \"ReplaceNetworkAclEntry\") || ($.eventName = \"ReplaceNetworkAclAssociation\") }"
    }
    gateway-changes = {
      description = "Cambio de gateways. Reabriría la salida a Internet"
      threshold   = 1
      pattern     = "{ ($.eventName = \"CreateCustomerGateway\") || ($.eventName = \"DeleteCustomerGateway\") || ($.eventName = \"AttachInternetGateway\") || ($.eventName = \"CreateInternetGateway\") || ($.eventName = \"DeleteInternetGateway\") || ($.eventName = \"DetachInternetGateway\") || ($.eventName = \"CreateNatGateway\") }"
    }
    route-changes = {
      description = "Cambio de tablas de rutas"
      threshold   = 1
      pattern     = "{ ($.eventName = \"CreateRoute\") || ($.eventName = \"CreateRouteTable\") || ($.eventName = \"ReplaceRoute\") || ($.eventName = \"ReplaceRouteTableAssociation\") || ($.eventName = \"DeleteRouteTable\") || ($.eventName = \"DeleteRoute\") || ($.eventName = \"DisassociateRouteTable\") }"
    }
    vpc-changes = {
      description = "Cambio de VPC o peering"
      threshold   = 1
      pattern     = "{ ($.eventName = \"CreateVpc\") || ($.eventName = \"DeleteVpc\") || ($.eventName = \"ModifyVpcAttribute\") || ($.eventName = \"AcceptVpcPeeringConnection\") || ($.eventName = \"CreateVpcPeeringConnection\") || ($.eventName = \"DeleteVpcPeeringConnection\") || ($.eventName = \"RejectVpcPeeringConnection\") }"
    }
    organizations-changes = {
      description = "Cambio en AWS Organizations o sus SCP"
      threshold   = 1
      pattern     = "{ $.eventSource = \"organizations.amazonaws.com\" && $.readOnly IS FALSE }"
    }

    # Específicas del incidente
    ecs-task-registration = {
      description = "Nueva definición de tarea ECS. Contrastar con el pipeline"
      threshold   = 1
      pattern     = "{ ($.eventSource = \"ecs.amazonaws.com\") && ($.eventName = \"RegisterTaskDefinition\") }"
    }
    s3-bulk-read = {
      description = "Lectura masiva de objetos del bucket de datos"
      threshold   = 100
      pattern     = "{ ($.eventSource = \"s3.amazonaws.com\") && ($.eventName = \"GetObject\") }"
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "this" {
  for_each = local.detections

  name           = "${var.name_prefix}-${each.key}"
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = each.value.pattern

  metric_transformation {
    name          = each.key
    namespace     = "${var.name_prefix}/security"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "this" {
  for_each = local.detections

  alarm_name          = "${var.name_prefix}-${each.key}"
  alarm_description   = each.value.description
  namespace           = "${var.name_prefix}/security"
  metric_name         = each.key
  statistic           = "Sum"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = each.value.threshold
  period              = 300
  evaluation_periods  = 1
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]

  depends_on = [aws_cloudwatch_log_metric_filter.this]
}
