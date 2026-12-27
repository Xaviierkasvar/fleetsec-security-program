# Registro, cumplimiento, detección y WAF.

mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/mock" }
  }
  mock_resource "aws_iam_service_linked_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/mock" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:123456789012:log-group:aws-waf-logs-mock" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-1:123456789012:mock" }
  }
  mock_resource "aws_wafv2_web_acl" {
    defaults = { arn = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/mock/00000000-0000-0000-0000-000000000000" }
  }
  mock_resource "aws_wafv2_ip_set" {
    defaults = { arn = "arn:aws:wafv2:us-east-1:123456789012:global/ipset/mock/00000000-0000-0000-0000-000000000000" }
  }
}

variables {
  name_prefix        = "fleetsec-test"
  account_id         = "123456789012"
  partition          = "aws"
  region             = "us-east-1"
  log_retention_days = 365
}

run "logging" {
  module {
    source = "../../modules/security-baseline/modules/logging"
  }

  variables {
    trail_name         = "fleetsec-test-trail"
    evidence_bucket_id = "mock"
    data_bucket_arn    = "arn:aws:s3:::mock"
    alert_emails       = []
    kms_key_arns = {
      logs   = "arn:aws:kms:us-east-1:123456789012:key/logs"
      events = "arn:aws:kms:us-east-1:123456789012:key/events"
    }
  }

  assert {
    condition     = aws_cloudtrail.this.is_multi_region_trail && aws_cloudtrail.this.enable_log_file_validation && aws_cloudtrail.this.kms_key_id == var.kms_key_arns.logs
    error_message = "CloudTrail debe ser multirregión, con validación y CMK."
  }
  assert {
    condition = anytrue([
      for s in aws_cloudtrail.this.advanced_event_selector :
      anytrue([for f in s.field_selector : f.field == "resources.type" && contains(coalesce(f.equals, []), "AWS::S3::Object")])
    ])
    error_message = "Faltan los eventos de datos de S3."
  }
  assert {
    condition = alltrue([
      for name in ["root-usage", "iam-changes", "security-group-changes", "kms-tampering", "trail-tampering"] :
      contains(keys(aws_cloudwatch_log_metric_filter.this), name) &&
      try(contains(aws_cloudwatch_metric_alarm.this[name].alarm_actions, aws_sns_topic.alerts.arn), false)
    ])
    error_message = "Falta un metric filter o su alarma hacia SNS."
  }
  assert {
    condition     = alltrue([for k, f in aws_cloudwatch_log_metric_filter.this : length(f.pattern) <= 1024])
    error_message = "CloudWatch limita el patrón a 1024 caracteres."
  }
}

run "config" {
  module {
    source = "../../modules/security-baseline/modules/config"
  }

  variables {
    regions     = ["us-east-1", "eu-west-1"]
    bucket_id   = "mock"
    kms_key_arn = "arn:aws:kms:us-east-1:123456789012:key/logs"
  }

  assert {
    condition     = alltrue([for r in var.regions : try(aws_config_configuration_recorder_status.this[r].is_enabled, false)])
    error_message = "Recorder deshabilitado en alguna región."
  }
  assert {
    condition = length(setsubtract(
      [
        "CLOUD_TRAIL_ENABLED", "ENCRYPTED_VOLUMES", "GUARDDUTY_ENABLED_CENTRALIZED",
        "S3_BUCKET_PUBLIC_READ_PROHIBITED", "IAM_PASSWORD_POLICY", "ROOT_ACCOUNT_MFA_ENABLED",
        "IAM_ROOT_ACCESS_KEY_CHECK",
      ],
      [for r in aws_config_config_rule.this : r.source[0].source_identifier]
    )) == 0
    error_message = "Falta una regla exigida de AWS Config."
  }
}

run "detection" {
  module {
    source = "../../modules/security-baseline/modules/detection"
  }

  variables {
    regions              = ["us-east-1", "eu-west-1", "sa-east-1"]
    artifacts_bucket_id  = "mock"
    threat_intel_content = "192.0.2.1"
    alerts_topic_arn     = "arn:aws:sns:us-east-1:123456789012:mock"
  }

  assert {
    condition = alltrue(flatten([
      for r in var.regions : [
        for f in ["S3_DATA_EVENTS", "EBS_MALWARE_PROTECTION"] :
        try(aws_guardduty_detector_feature.this["${r}/${f}"].status == "ENABLED" && aws_guardduty_detector.this[r].enable, false)
      ]
    ]))
    error_message = "GuardDuty incompleto en alguna región."
  }
  assert {
    condition = (
      jsondecode(aws_cloudwatch_event_rule.findings["high"].event_pattern).detail == { severity = [{ numeric = [">=", 7] }] } &&
      aws_cloudwatch_event_target.sns["high"].arn == var.alerts_topic_arn
    )
    error_message = "Los hallazgos HIGH+ no llegan a SNS."
  }
  assert {
    # Medium equivale a severidades de 4.0 a 6.9.
    condition = (
      jsondecode(aws_cloudwatch_event_rule.findings["identity"].event_pattern).detail.severity[0].numeric[0] == ">=" &&
      jsondecode(aws_cloudwatch_event_rule.findings["identity"].event_pattern).detail.severity[0].numeric[1] <= 4 &&
      anytrue([
        for t in jsondecode(aws_cloudwatch_event_rule.findings["identity"].event_pattern).detail.type :
        startswith("UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B", t.prefix)
      ]) &&
      aws_cloudwatch_event_target.sns["identity"].arn == var.alerts_topic_arn
    )
    error_message = "ConsoleLoginSuccess.B (Medium) no genera aviso."
  }
  assert {
    condition = keys(aws_cloudwatch_event_target.forward) == [
      "eu-west-1/high", "eu-west-1/identity", "sa-east-1/high", "sa-east-1/identity",
    ]
    error_message = "Alguna región secundaria no reenvía sus hallazgos."
  }
  assert {
    condition     = length(aws_securityhub_standards_subscription.this) == 2
    error_message = "Deben habilitarse FSBP y CIS v1.4."
  }
}

run "waf_cloudfront" {
  module {
    source = "../../modules/security-baseline/modules/waf"
  }

  variables {
    name                = "fleetsec-test-cloudfront"
    scope               = "CLOUDFRONT"
    allowed_countries   = ["CO", "PE", "US"]
    geo_exception_cidrs = []
    logs_kms_key_arn    = "arn:aws:kms:us-east-1:123456789012:key/logs"
  }

  assert {
    condition = alltrue([
      for name in ["AWSManagedRulesSQLiRuleSet", "AWSManagedRulesKnownBadInputsRuleSet"] :
      anytrue([
        for r in aws_wafv2_web_acl.this.rule :
        r.name == name &&
        length(r.override_action[0].none) == 1 &&
        length(r.statement[0].managed_rule_group_statement[0].rule_action_override) == 0
      ])
    ])
    error_message = "SQLi y KnownBadInputs deben bloquear sin excepciones."
  }
  assert {
    condition = anytrue([
      for r in aws_wafv2_web_acl.this.rule :
      r.name == "auth-rate-limit" &&
      try(r.statement[0].rate_based_statement[0].limit == 1000 && r.statement[0].rate_based_statement[0].evaluation_window_sec == 300 && r.statement[0].rate_based_statement[0].aggregate_key_type == "IP", false)
    ])
    error_message = "El límite de autenticación debe ser 1000 cada 5 min por IP."
  }
}
