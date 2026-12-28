# Se instancia dos veces: CLOUDFRONT (autoritativa) y REGIONAL (ALB, segunda barrera).
#
# En el ALB la IP de origen es la de CloudFront. Se usa X-Forwarded-For, pero
# AWS WAF toma la PRIMERA dirección de la cabecera, que el cliente puede
# falsificar. Por eso geo y rate limit deciden en CLOUDFRONT, donde la IP es la
# de la conexión real.
#
# Sin CloudFront delante (behind_cloudfront = false), el ALB ve la IP real y la
# cabecera se ignora.

locals {
  forwarded = var.scope == "REGIONAL" && var.behind_cloudfront

  # Reglas del CommonRuleSet que solo cuentan. El motivo de cada una está en infra/README.md.
  common_count = toset([
    "NoUserAgent_HEADER",
    "SizeRestrictions_BODY",
    "CrossSiteScripting_BODY",
  ])
}

resource "aws_wafv2_ip_set" "geo_exceptions" {
  name               = "${var.name}-geo-exceptions"
  description        = "Excepciones a la restriccion geografica, con vencimiento en su ticket"
  scope              = var.scope
  ip_address_version = "IPV4"
  addresses          = var.geo_exception_cidrs
}

resource "aws_wafv2_web_acl" "this" {
  name  = var.name
  scope = var.scope

  default_action {
    allow {}
  }

  # Bloquea si el país no está permitido Y la IP no es una excepción vigente.
  rule {
    name     = "geo-restriction"
    priority = 0

    action {
      block {}
    }

    statement {
      and_statement {
        statement {
          not_statement {
            statement {
              geo_match_statement {
                country_codes = var.allowed_countries

                dynamic "forwarded_ip_config" {
                  for_each = local.forwarded ? [1] : []
                  content {
                    header_name = "X-Forwarded-For"
                    # Cabecera inválida: no cuenta como país permitido, se bloquea.
                    fallback_behavior = "NO_MATCH"
                  }
                }
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              ip_set_reference_statement {
                arn = aws_wafv2_ip_set.geo_exceptions.arn

                dynamic "ip_set_forwarded_ip_config" {
                  for_each = local.forwarded ? [1] : []
                  content {
                    header_name       = "X-Forwarded-For"
                    fallback_behavior = "NO_MATCH"
                    # CloudFront añade la IP real al final: es la única no falsificable.
                    position = "LAST"
                  }
                }
              }
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "geo-restriction"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "auth-rate-limit"
    priority = 1

    action {
      block {
        custom_response {
          response_code = 429
        }
      }
    }

    statement {
      rate_based_statement {
        limit                 = 1000
        evaluation_window_sec = 300
        aggregate_key_type    = local.forwarded ? "FORWARDED_IP" : "IP"

        dynamic "forwarded_ip_config" {
          for_each = local.forwarded ? [1] : []
          content {
            header_name       = "X-Forwarded-For"
            fallback_behavior = "MATCH"
          }
        }

        scope_down_statement {
          byte_match_statement {
            search_string         = "/auth/"
            positional_constraint = "STARTS_WITH"

            field_to_match {
              uri_path {}
            }
            text_transformation {
              priority = 0
              type     = "URL_DECODE"
            }
            text_transformation {
              priority = 1
              type     = "NORMALIZE_PATH"
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "auth-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesSQLiRuleSet"
    priority = 10

    # none = respeta la acción BLOCK de cada regla del grupo.
    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesSQLiRuleSet"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSManagedRulesSQLiRuleSet"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 20

    # none = respeta la acción BLOCK de cada regla del grupo.
    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSManagedRulesKnownBadInputsRuleSet"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 30

    # none = respeta la acción BLOCK de cada regla del grupo.
    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesCommonRuleSet"

        dynamic "rule_action_override" {
          for_each = local.common_count
          content {
            name = rule_action_override.value
            action_to_use {
              count {}
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AWSManagedRulesCommonRuleSet"
      sampled_requests_enabled   = true
    }
  }

  # Tor, VPN y proxies. Cuenta en lugar de bloquear: hay usuarios legítimos con VPN.
  # Solo donde la IP de conexión es la del cliente, que es la que evalúa el grupo.
  dynamic "rule" {
    for_each = local.forwarded ? [] : [1]
    content {
      name     = "AWSManagedRulesAnonymousIpList"
      priority = 40

      override_action {
        count {}
      }

      statement {
        managed_rule_group_statement {
          vendor_name = "AWS"
          name        = "AWSManagedRulesAnonymousIpList"
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "AWSManagedRulesAnonymousIpList"
        sampled_requests_enabled   = true
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = var.name
    sampled_requests_enabled   = true
  }
}

# El nombre debe empezar por aws-waf-logs-.
resource "aws_cloudwatch_log_group" "waf" {
  name              = "aws-waf-logs-${var.name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.logs_kms_key_arn
}

resource "aws_wafv2_web_acl_logging_configuration" "this" {
  resource_arn            = aws_wafv2_web_acl.this.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]

  redacted_fields {
    single_header {
      name = "authorization"
    }
  }
  redacted_fields {
    single_header {
      name = "cookie"
    }
  }
  redacted_fields {
    single_header {
      name = "x-origin-verify"
    }
  }
  # /drivers/search?q= lleva nombres de personas (Ley 1581).
  redacted_fields {
    query_string {}
  }
}
