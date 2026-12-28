resource "aws_db_subnet_group" "this" {
  name       = "${var.name_prefix}-data"
  subnet_ids = var.subnet_ids
}

resource "aws_db_parameter_group" "this" {
  name_prefix = "${var.name_prefix}-pg17-"
  family      = "postgres17"

  # rds.force_ssl es el control efectivo: rechaza conexiones sin TLS.
  parameter {
    name         = "rds.force_ssl"
    value        = "1"
    apply_method = "pending-reboot"
  }

  # ssl=1 habilita TLS en el servidor. AWS no documenta si es modificable en
  # RDS PostgreSQL. Si la API lo rechaza, desactivar con manage_ssl_parameter:
  # rds.force_ssl mantiene la garantía.
  dynamic "parameter" {
    for_each = var.manage_ssl_parameter ? [1] : []
    content {
      name         = "ssl"
      value        = "1"
      apply_method = "pending-reboot"
    }
  }

  parameter {
    name         = "log_connections"
    value        = "1"
    apply_method = "pending-reboot"
  }

  parameter {
    name         = "log_disconnections"
    value        = "1"
    apply_method = "pending-reboot"
  }

  parameter {
    name         = "log_statement"
    value        = "ddl"
    apply_method = "pending-reboot"
  }

  # Sin parámetros en los errores: podrían contener datos personales.
  parameter {
    name         = "log_parameter_max_length_on_error"
    value        = "0"
    apply_method = "pending-reboot"
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_db_instance" "this" {
  #checkov:skip=CKV2_AWS_69:Falso positivo. rds.force_ssl=1 está en el parameter group y lo comprueba terraform test (database)
  identifier     = "${var.name_prefix}-postgres"
  engine         = "postgres"
  engine_version = "17"
  instance_class = var.instance_class
  db_name        = "fleetsec"

  allocated_storage     = var.allocated_storage
  max_allocated_storage = var.max_allocated_storage
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = var.kms_key_arns.rds

  # RDS crea la contraseña en Secrets Manager: no pasa por Terraform ni por su estado.
  username                            = "fleetsec_admin"
  manage_master_user_password         = true
  master_user_secret_kms_key_id       = var.kms_key_arns.secrets
  iam_database_authentication_enabled = true

  multi_az               = var.multi_az
  publicly_accessible    = false
  db_subnet_group_name   = aws_db_subnet_group.this.name
  vpc_security_group_ids = var.security_group_ids
  parameter_group_name   = aws_db_parameter_group.this.name
  ca_cert_identifier     = "rds-ca-rsa2048-g1"

  backup_retention_period   = var.backup_retention_days
  backup_window             = "07:00-08:00"
  maintenance_window        = "sun:08:30-sun:09:30"
  copy_tags_to_snapshot     = true
  deletion_protection       = var.ephemeral ? false : true
  skip_final_snapshot       = var.ephemeral
  final_snapshot_identifier = var.ephemeral ? null : "${var.name_prefix}-postgres-final"

  auto_minor_version_upgrade      = true
  enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]
  monitoring_interval             = 60
  monitoring_role_arn             = aws_iam_role.monitoring.arn
  performance_insights_enabled    = true
  performance_insights_kms_key_id = var.kms_key_arns.rds
}

# El secreto gestionado rota cada 7 días por defecto. Se ajusta a los 30 pedidos.
# No necesita Lambda: RDS ejecuta la rotación.
resource "aws_secretsmanager_secret_rotation" "master" {
  secret_id = aws_db_instance.this.master_user_secret[0].secret_arn

  rotation_rules {
    automatically_after_days = var.rotation_days
  }
}

resource "aws_iam_role" "monitoring" {
  name = "${var.name_prefix}-rds-monitoring"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "monitoring.rds.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = var.account_id } }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "monitoring" {
  role       = aws_iam_role.monitoring.name
  policy_arn = "arn:${var.partition}:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
}
