# CIS 3.5 pide el rol vinculado al servicio, no uno propio.
resource "aws_iam_service_linked_role" "config" {
  count = var.service_linked_role_arn == null ? 1 : 0

  aws_service_name = "config.amazonaws.com"
}

locals {
  recorder_role_arn = var.service_linked_role_arn == null ? aws_iam_service_linked_role.config[0].arn : var.service_linked_role_arn
}

# Graba en todas las regiones hacia un único bucket. Los recursos globales, solo
# en la principal para no duplicarlos.
resource "aws_config_configuration_recorder" "this" {
  #checkov:skip=CKV2_AWS_48:Exige recursos globales en cada región, lo que los duplica. Se graban solo en la principal
  for_each = var.regions

  region   = each.value
  name     = var.name_prefix
  role_arn = local.recorder_role_arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = each.value == var.region
  }
}

resource "aws_config_delivery_channel" "this" {
  for_each = aws_config_configuration_recorder.this

  region         = each.key
  name           = var.name_prefix
  s3_bucket_name = var.bucket_id
  s3_kms_key_arn = var.kms_key_arn

  snapshot_delivery_properties {
    delivery_frequency = "TwentyFour_Hours"
  }
}

resource "aws_config_configuration_recorder_status" "this" {
  for_each = aws_config_delivery_channel.this

  region     = each.key
  name       = aws_config_configuration_recorder.this[each.key].name
  is_enabled = true
}

locals {
  rules = {
    # Exigidas por el escenario
    cloudtrail-enabled               = { id = "CLOUD_TRAIL_ENABLED" }
    encrypted-volumes                = { id = "ENCRYPTED_VOLUMES" }
    guardduty-enabled-centralized    = { id = "GUARDDUTY_ENABLED_CENTRALIZED" }
    s3-bucket-public-read-prohibited = { id = "S3_BUCKET_PUBLIC_READ_PROHIBITED" }
    iam-password-policy = {
      id = "IAM_PASSWORD_POLICY"
      parameters = {
        RequireUppercaseCharacters = "true"
        RequireLowercaseCharacters = "true"
        RequireSymbols             = "true"
        RequireNumbers             = "true"
        MinimumPasswordLength      = "14"
        PasswordReusePrevention    = "24"
        MaxPasswordAge             = "90"
      }
    }
    root-account-mfa-enabled = { id = "ROOT_ACCOUNT_MFA_ENABLED" }

    # Terraform no puede impedir que root tenga claves: este es el control detectivo
    iam-root-access-key-check = { id = "IAM_ROOT_ACCESS_KEY_CHECK" }

    # Vinculadas al incidente y al resto del módulo
    iam-user-no-policies-check          = { id = "IAM_USER_NO_POLICIES_CHECK" }
    iam-policy-no-statements-with-admin = { id = "IAM_POLICY_NO_STATEMENTS_WITH_ADMIN_ACCESS" }
    restricted-ssh                      = { id = "INCOMING_SSH_DISABLED" }
    rds-instance-public-access-check    = { id = "RDS_INSTANCE_PUBLIC_ACCESS_CHECK" }
    cmk-backing-key-rotation-enabled    = { id = "CMK_BACKING_KEY_ROTATION_ENABLED" }
    ec2-imdsv2-check                    = { id = "EC2_IMDSV2_CHECK" }
  }
}

resource "aws_config_config_rule" "this" {
  for_each = { for k, r in local.rules : k => r if !contains(var.excluded_rules, k) }

  name             = each.key
  input_parameters = try(jsonencode(each.value.parameters), null)

  source {
    owner             = "AWS"
    source_identifier = each.value.id
  }

  depends_on = [aws_config_configuration_recorder.this]
}
