# --- GuardDuty en todas las regiones configuradas ---

resource "aws_guardduty_detector" "this" {
  #checkov:skip=CKV2_AWS_3:Pide administración desde Organizations. Aquí se activa por región en una sola cuenta
  for_each = local.regions

  region                       = each.value
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

locals {
  # Sin GuardDuty no hay detectores, reglas ni reenvíos.
  regions = var.enable_guardduty ? var.regions : []

  features = toset(["S3_DATA_EVENTS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS"])

  region_features = {
    for pair in setproduct(local.regions, local.features) :
    "${pair[0]}/${pair[1]}" => { region = pair[0], feature = pair[1] }
  }

  secondary_regions = setsubtract(local.regions, [var.region])
  main_bus_arn      = "arn:${var.partition}:events:${var.region}:${var.account_id}:event-bus/default"

  # Las reglas no se solapan: cada evento de hallazgo genera un solo aviso.
  finding_rules = {
    # HIGH y CRITICAL, de cualquier tipo.
    high = {
      severity = [{ numeric = [">=", 7] }]
    }
    # MEDIUM sobre identidades. ConsoleLoginSuccess.B, primer evento del
    # incidente, es Medium por defecto: con solo HIGH+ no habría avisado.
    identity = {
      severity = [{ numeric = [">=", 4, "<", 7] }]
      type = [
        for tactic in [
          "UnauthorizedAccess", "InitialAccess", "CredentialAccess",
          "PrivilegeEscalation", "Persistence", "DefenseEvasion", "Recon",
        ] : { prefix = "${tactic}:IAMUser/" }
      ]
    }
  }

  event_patterns = {
    for name, detail in local.finding_rules : name => jsonencode({
      source      = ["aws.guardduty"]
      detail-type = ["GuardDuty Finding"]
      detail      = detail
    }) if var.enable_guardduty
  }

  forwards = {
    for pair in setproduct(local.secondary_regions, keys(local.finding_rules)) :
    "${pair[0]}/${pair[1]}" => { region = pair[0], rule = pair[1] }
  }
}

resource "aws_guardduty_detector_feature" "this" {
  for_each = local.region_features

  region      = each.value.region
  detector_id = aws_guardduty_detector.this[each.value.region].id
  name        = each.value.feature
  status      = "ENABLED"
}

# --- Threat intel del incidente ---

resource "aws_s3_object" "threat_intel" {
  #checkov:skip=CKV_AWS_186:Lista pública de IP maliciosas. Con SSE-S3, GuardDuty la lee sin abrir la CMK de registros
  count = var.enable_guardduty ? 1 : 0

  bucket                 = var.artifacts_bucket_id
  key                    = "threat-intel/fleetsec-threat-intel-set.txt"
  content                = var.threat_intel_content
  content_type           = "text/plain"
  server_side_encryption = "AES256"
}

resource "aws_guardduty_threatintelset" "incident" {
  count = var.enable_guardduty ? 1 : 0

  name        = "${var.name_prefix}-incident-iocs"
  detector_id = aws_guardduty_detector.this[var.region].id
  format      = "TXT"
  location    = "https://s3.amazonaws.com/${aws_s3_object.threat_intel[0].bucket}/${aws_s3_object.threat_intel[0].key}"
  activate    = true
}

# --- Hallazgos hacia SNS. Las demás regiones reenvían al bus principal ---

resource "aws_cloudwatch_event_rule" "findings" {
  for_each = local.event_patterns

  name          = "${var.name_prefix}-guardduty-${each.key}"
  description   = "Hallazgos GuardDuty: ${each.key}"
  event_pattern = each.value
}

resource "aws_cloudwatch_event_target" "sns" {
  for_each = aws_cloudwatch_event_rule.findings

  rule = each.value.name
  arn  = var.alerts_topic_arn
}

resource "aws_cloudwatch_event_rule" "forward" {
  for_each = local.forwards

  region        = each.value.region
  name          = "${var.name_prefix}-guardduty-${each.value.rule}-forward"
  description   = "Reenvía hallazgos a ${var.region}: ${each.value.rule}"
  event_pattern = local.event_patterns[each.value.rule]
}

resource "aws_cloudwatch_event_target" "forward" {
  for_each = local.forwards

  region   = each.value.region
  rule     = aws_cloudwatch_event_rule.forward[each.key].name
  arn      = local.main_bus_arn
  role_arn = aws_iam_role.forward[0].arn
}

resource "aws_iam_role" "forward" {
  count = var.enable_guardduty ? 1 : 0

  name = "${var.name_prefix}-guardduty-forward"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = var.account_id } }
    }]
  })
}

resource "aws_iam_role_policy" "forward" {
  count = var.enable_guardduty ? 1 : 0

  name = "put-events-main-bus"
  role = aws_iam_role.forward[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "events:PutEvents"
      Resource = local.main_bus_arn
    }]
  })
}

# --- Security Hub ---

resource "aws_securityhub_account" "this" {
  count = var.enable_security_hub ? 1 : 0

  enable_default_standards  = false
  control_finding_generator = "SECURITY_CONTROL"
}

resource "aws_securityhub_standards_subscription" "this" {
  for_each = {
    for k, v in {
      fsbp   = "aws-foundational-security-best-practices/v/1.0.0"
      cis-14 = "cis-aws-foundations-benchmark/v/1.4.0"
    } : k => v if var.enable_security_hub
  }

  standards_arn = "arn:${var.partition}:securityhub:${var.region}::standards/${each.value}"

  depends_on = [aws_securityhub_account.this]
}
