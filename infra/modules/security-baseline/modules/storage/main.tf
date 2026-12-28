# Cuatro buckets con garantías distintas:
#   data        datos de la aplicación
#   evidence    CloudTrail y Flow Logs, Object Lock COMPLIANCE
#   config      AWS Config y artefactos de detección. Config no admite buckets
#               con retención por defecto de Object Lock
#   access-logs access logs de S3 y ALB. Solo admiten SSE-S3 y tampoco admiten
#               retención por defecto

locals {
  buckets = {
    data        = { kms = var.kms_key_arns.s3 }
    evidence    = { kms = var.kms_key_arns.logs }
    config      = { kms = var.kms_key_arns.logs }
    access-logs = { kms = null }
  }

  bucket_names = { for k, _ in local.buckets : k => "${var.name_prefix}-${k}-${var.account_id}" }
  bucket_arns  = { for k, n in local.bucket_names : k => "arn:${var.partition}:s3:::${n}" }
  trail_arn    = "arn:${var.partition}:cloudtrail:${var.region}:${var.account_id}:trail/${var.trail_name}"
  same_account = { StringEquals = { "aws:SourceAccount" = var.account_id } }

  service_statements = {
    data = []
    evidence = [
      {
        Sid       = "CloudTrailAcl"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = local.bucket_arns["evidence"]
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "CloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arns["evidence"]}/cloudtrail/AWSLogs/${var.account_id}/*"
        Condition = { StringEquals = {
          "aws:SourceArn" = local.trail_arn
          "s3:x-amz-acl"  = "bucket-owner-full-control"
        } }
      },
      {
        Sid       = "FlowLogsWrite"
        Effect    = "Allow"
        Principal = { Service = "delivery.logs.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arns["evidence"]}/vpc-flow-logs/AWSLogs/${var.account_id}/*"
        Condition = { StringEquals = {
          "aws:SourceAccount" = var.account_id
          "s3:x-amz-acl"      = "bucket-owner-full-control"
        } }
      },
      {
        Sid       = "FlowLogsAcl"
        Effect    = "Allow"
        Principal = { Service = "delivery.logs.amazonaws.com" }
        Action    = ["s3:GetBucketAcl", "s3:ListBucket"]
        Resource  = local.bucket_arns["evidence"]
        Condition = local.same_account
      },
    ]
    config = [
      {
        Sid       = "ConfigCheck"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = ["s3:GetBucketAcl", "s3:ListBucket"]
        Resource  = local.bucket_arns["config"]
        Condition = local.same_account
      },
      {
        Sid       = "ConfigWrite"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arns["config"]}/AWSLogs/${var.account_id}/Config/*"
        Condition = { StringEquals = {
          "aws:SourceAccount" = var.account_id
          "s3:x-amz-acl"      = "bucket-owner-full-control"
        } }
      },
    ]
    access-logs = [
      {
        Sid       = "S3AccessLogs"
        Effect    = "Allow"
        Principal = { Service = "logging.s3.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arns["access-logs"]}/s3/*"
        Condition = local.same_account
      },
      {
        Sid       = "AlbAccessLogs"
        Effect    = "Allow"
        Principal = { Service = "logdelivery.elasticloadbalancing.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arns["access-logs"]}/alb/AWSLogs/${var.account_id}/*"
      },
    ]
  }
}

resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket" "this" {
  #checkov:skip=CKV_AWS_144:La copia entre regiones duplica el dato personal en otra jurisdicción. Se difiere a un análisis de transferencia (Ley 1581, art. 26)
  #checkov:skip=CKV2_AWS_62:La detección de acceso usa eventos de datos de CloudTrail y GuardDuty S3 Protection, no notificaciones del bucket
  #checkov:skip=CKV_AWS_145:access-logs solo admite SSE-S3 por limitación del servicio. Los demás usan CMK y lo comprueba terraform test
  #checkov:skip=CKV_AWS_18:access-logs no puede registrarse a sí mismo. Los demás lo tienen y lo comprueba terraform test
  #checkov:skip=CKV2_AWS_6:Falso positivo. Checkov no enlaza recursos hermanos con for_each. Lo comprueba terraform test (storage)
  #checkov:skip=CKV2_AWS_61:Falso positivo por for_each. Lo comprueba terraform test (storage)
  #checkov:skip=CKV_AWS_19:Falso positivo por for_each. Lo comprueba terraform test (storage)
  #checkov:skip=CKV_AWS_21:Falso positivo por for_each. Lo comprueba terraform test (storage)
  for_each = local.buckets

  bucket              = local.bucket_names[each.key]
  object_lock_enabled = each.key == "evidence"
  force_destroy       = var.ephemeral
}

resource "aws_s3_bucket_ownership_controls" "this" {
  for_each = aws_s3_bucket.this

  bucket = each.value.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  for_each = aws_s3_bucket.this

  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "this" {
  for_each = aws_s3_bucket.this

  bucket = each.value.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  for_each = local.buckets

  bucket = aws_s3_bucket.this[each.key].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = each.value.kms == null ? "AES256" : "aws:kms"
      kms_master_key_id = each.value.kms
    }
    bucket_key_enabled = each.value.kms != null
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "this" {
  for_each = aws_s3_bucket.this

  bucket = each.value.id

  rule {
    id     = "glacier-180"
    status = "Enabled"
    filter {}

    transition {
      days          = 180
      storage_class = "GLACIER"
    }
    noncurrent_version_transition {
      noncurrent_days = 180
      storage_class   = "GLACIER"
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.this]
}

# COMPLIANCE no se puede acortar ni retirar, ni siquiera como root, hasta que venza.
resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  bucket = aws_s3_bucket.this["evidence"].id

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.object_lock_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.this]
}

resource "aws_s3_bucket_logging" "this" {
  for_each = { for k, b in aws_s3_bucket.this : k => b if k != "access-logs" }

  bucket        = each.value.id
  target_bucket = aws_s3_bucket.this["access-logs"].id
  target_prefix = "s3/${each.key}/"
}

resource "aws_s3_bucket_policy" "this" {
  for_each = aws_s3_bucket.this

  bucket = each.value.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.bucket_arns[each.key], "${local.bucket_arns[each.key]}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      }],
      # jsondecode(jsonencode()) unifica tipos entre buckets con y sin sentencias.
      jsondecode(jsonencode(local.service_statements[each.key]))
    )
  })

  depends_on = [aws_s3_bucket_public_access_block.this]
}
