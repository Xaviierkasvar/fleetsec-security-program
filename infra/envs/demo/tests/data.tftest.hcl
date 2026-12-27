# Cifrado, almacenamiento y base de datos. Proveedor simulado: sin AWS.

mock_provider "aws" {
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000000" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/mock" }
  }
  mock_resource "aws_db_instance" {
    defaults = {
      master_user_secret = [{
        kms_key_id    = "mock"
        secret_arn    = "arn:aws:secretsmanager:us-east-1:123456789012:secret:rds!db-mock"
        secret_status = "active"
      }]
    }
  }
}

variables {
  name_prefix = "fleetsec-test"
  account_id  = "123456789012"
  partition   = "aws"
  region      = "us-east-1"
  kms_key_arns = {
    rds     = "arn:aws:kms:us-east-1:123456789012:key/rds"
    s3      = "arn:aws:kms:us-east-1:123456789012:key/s3"
    ecs     = "arn:aws:kms:us-east-1:123456789012:key/ecs"
    secrets = "arn:aws:kms:us-east-1:123456789012:key/secrets"
    cache   = "arn:aws:kms:us-east-1:123456789012:key/cache"
    logs    = "arn:aws:kms:us-east-1:123456789012:key/logs"
    events  = "arn:aws:kms:us-east-1:123456789012:key/events"
  }
}

run "kms" {
  module {
    source = "../../modules/security-baseline/modules/kms"
  }

  assert {
    condition     = length(setsubtract(["rds", "s3", "ecs", "cache"], keys(aws_kms_key.this))) == 0
    error_message = "Falta una CMK por servicio."
  }
  assert {
    condition     = alltrue([for k in aws_kms_key.this : k.enable_key_rotation && k.rotation_period_in_days == 365])
    error_message = "Toda CMK debe rotar cada año."
  }
  assert {
    condition = alltrue(flatten([
      for k in aws_kms_key.this : [
        for s in jsondecode(k.policy).Statement :
        s.Principal != "*" && try(s.Principal.AWS, "") != "*"
      ]
    ]))
    error_message = "Una key policy admite Principal AWS *."
  }
}

run "storage" {
  module {
    source = "../../modules/security-baseline/modules/storage"
  }

  variables {
    trail_name       = "fleetsec-test-trail"
    object_lock_days = 365
  }

  assert {
    condition = (
      aws_s3_account_public_access_block.this.block_public_acls &&
      aws_s3_account_public_access_block.this.block_public_policy &&
      aws_s3_account_public_access_block.this.ignore_public_acls &&
      aws_s3_account_public_access_block.this.restrict_public_buckets
    )
    error_message = "Block Public Access de cuenta incompleto."
  }
  assert {
    condition = alltrue([
      for k, c in aws_s3_bucket_server_side_encryption_configuration.this :
      one(one(c.rule).apply_server_side_encryption_by_default).sse_algorithm == "aws:kms"
      if k != "access-logs"
    ])
    error_message = "Un bucket distinto de access-logs no usa SSE-KMS."
  }
  assert {
    condition = alltrue([
      for k in keys(aws_s3_bucket.this) : try(
        aws_s3_bucket_public_access_block.this[k].block_public_acls &&
        aws_s3_bucket_public_access_block.this[k].block_public_policy &&
        aws_s3_bucket_public_access_block.this[k].ignore_public_acls &&
        aws_s3_bucket_public_access_block.this[k].restrict_public_buckets, false
      )
    ])
    error_message = "Bucket sin bloqueo de acceso público."
  }
  assert {
    condition     = alltrue([for v in aws_s3_bucket_versioning.this : v.versioning_configuration[0].status == "Enabled"])
    error_message = "Bucket sin versionado."
  }
  assert {
    condition = alltrue([
      for l in aws_s3_bucket_lifecycle_configuration.this :
      anytrue([for t in l.rule[0].transition : t.days == 180 && t.storage_class == "GLACIER"])
    ])
    error_message = "Falta la transición a Glacier a 180 días."
  }
  assert {
    condition     = aws_s3_bucket.this["evidence"].object_lock_enabled && aws_s3_bucket_object_lock_configuration.evidence.rule[0].default_retention[0].mode == "COMPLIANCE"
    error_message = "El bucket de evidencias no tiene Object Lock COMPLIANCE."
  }
  assert {
    condition     = !aws_s3_bucket.this["config"].object_lock_enabled && !aws_s3_bucket.this["access-logs"].object_lock_enabled
    error_message = "Config y access logs no admiten retención por defecto."
  }
  assert {
    condition     = length(setsubtract(["data", "evidence", "config"], keys(aws_s3_bucket_logging.this))) == 0
    error_message = "Bucket sin access logging."
  }
  assert {
    condition = alltrue([
      for p in aws_s3_bucket_policy.this :
      anytrue([for s in jsondecode(p.policy).Statement : s.Effect == "Deny" && try(s.Condition.Bool["aws:SecureTransport"], "") == "false"])
    ])
    error_message = "Bucket que acepta tráfico sin TLS."
  }
}

run "database" {
  module {
    source = "../../modules/security-baseline/modules/database"
  }

  variables {
    subnet_ids           = ["subnet-a", "subnet-b"]
    security_group_ids   = ["sg-data"]
    instance_class       = "db.m7g.large"
    rotation_days        = 30
    manage_ssl_parameter = true
  }

  assert {
    condition     = aws_db_instance.this.multi_az && aws_db_instance.this.storage_encrypted && aws_db_instance.this.kms_key_id == var.kms_key_arns.rds
    error_message = "RDS debe ser Multi-AZ y cifrarse con su CMK."
  }
  assert {
    condition     = !aws_db_instance.this.publicly_accessible
    error_message = "RDS tiene endpoint público."
  }
  assert {
    condition     = aws_db_instance.this.backup_retention_period == 7
    error_message = "Los backups deben conservarse 7 días."
  }
  assert {
    condition = alltrue([
      for name in ["ssl", "rds.force_ssl", "log_connections"] :
      anytrue([for p in aws_db_parameter_group.this.parameter : p.name == name && p.value == "1"])
    ])
    error_message = "Falta ssl, rds.force_ssl o log_connections."
  }
  assert {
    condition     = aws_db_instance.this.manage_master_user_password && one(aws_secretsmanager_secret_rotation.master.rotation_rules).automatically_after_days == 30
    error_message = "La credencial de RDS no rota a 30 días en Secrets Manager."
  }
}

run "cache" {
  module {
    source = "../../modules/security-baseline/modules/cache"
  }

  variables {
    subnet_ids         = ["subnet-a", "subnet-b"]
    security_group_ids = ["sg-cache"]
    node_type          = "cache.t4g.small"
    token_version      = 1
  }

  assert {
    condition     = aws_elasticache_replication_group.this.transit_encryption_enabled && aws_elasticache_replication_group.this.transit_encryption_mode == "required"
    error_message = "Valkey admite conexiones sin TLS."
  }
  assert {
    condition     = tobool(aws_elasticache_replication_group.this.at_rest_encryption_enabled) && aws_elasticache_replication_group.this.kms_key_id == var.kms_key_arns.cache
    error_message = "Valkey no se cifra en reposo con su CMK."
  }
  assert {
    condition     = aws_elasticache_replication_group.this.multi_az_enabled && aws_elasticache_replication_group.this.automatic_failover_enabled && aws_elasticache_replication_group.this.num_cache_clusters >= 2
    error_message = "Valkey no conmuta entre zonas."
  }
  assert {
    condition = (
      aws_elasticache_replication_group.this.auth_token_wo_version == var.token_version &&
      aws_secretsmanager_secret_version.url.secret_string_wo_version == var.token_version &&
      aws_elasticache_replication_group.this.auth_token == null &&
      aws_secretsmanager_secret_version.url.secret_string == null
    )
    error_message = "El token de Valkey falta, no es write-only o rota por separado."
  }
}
