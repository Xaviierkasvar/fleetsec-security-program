# Valkey para el rate limiting de la API. Solo guarda contadores: sin copias.

# El token es efímero y se entrega con argumentos write-only a ElastiCache y a
# Secrets Manager: no queda ni en el plan ni en el estado. Los dos se escriben en
# el mismo apply. Si uno falla a medias, subir token_version los vuelve a igualar.
ephemeral "random_password" "token" {
  length  = 64
  special = false
}

resource "aws_elasticache_subnet_group" "this" {
  name       = "${var.name_prefix}-cache"
  subnet_ids = var.subnet_ids
}

resource "aws_elasticache_replication_group" "this" {
  #checkov:skip=CKV_AWS_31:Falso positivo. El token va en auth_token_wo, que esta versión no reconoce. Lo comprueba terraform test (cache)
  replication_group_id = "${var.name_prefix}-cache"
  description          = "Rate limiting de la API"
  engine               = "valkey"
  engine_version       = "8.0"
  node_type            = var.node_type
  port                 = 6379

  num_cache_clusters         = 2
  multi_az_enabled           = true
  automatic_failover_enabled = true

  subnet_group_name  = aws_elasticache_subnet_group.this.name
  security_group_ids = var.security_group_ids

  at_rest_encryption_enabled = true
  kms_key_id                 = var.kms_key_arns.cache
  transit_encryption_enabled = true
  transit_encryption_mode    = "required"

  # ROTATE conserva el token anterior hasta la siguiente rotación, para no
  # cortar las tareas en curso.
  auth_token_wo              = ephemeral.random_password.token.result
  auth_token_wo_version      = var.token_version
  auth_token_update_strategy = "ROTATE"

  auto_minor_version_upgrade = true
  maintenance_window         = "sun:09:30-sun:10:30"
}

resource "aws_secretsmanager_secret" "url" {
  #checkov:skip=CKV2_AWS_57:El token se rota a la vez en ElastiCache y aquí subiendo token_version. Una rotación solo del secreto los desincronizaría
  name                    = "${var.name_prefix}/redis-url"
  description             = "REDIS_URL de la API, con token y TLS"
  kms_key_id              = var.kms_key_arns.secrets
  recovery_window_in_days = var.ephemeral ? 0 : 30
}

resource "aws_secretsmanager_secret_version" "url" {
  secret_id                = aws_secretsmanager_secret.url.id
  secret_string_wo         = "rediss://:${ephemeral.random_password.token.result}@${aws_elasticache_replication_group.this.primary_endpoint_address}:6379/0"
  secret_string_wo_version = var.token_version
}
