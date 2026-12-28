# Dos servicios con identidades separadas:
#   api       entra a RDS con token IAM de corta vida, solo como fleetsec_app
#   migrator  tarea puntual que crea el esquema y el rol de aplicación. Es la
#             única que recibe la credencial maestra
#
# Los secretos los inyecta el execution role al arrancar. El código que corre en
# el contenedor solo dispone del task role.

locals {
  image = "${aws_ecr_repository.app.repository_url}@${var.image_digest}"

  database_env = {
    AWS_REGION = var.region
    DB_HOST    = var.db_address
    DB_PORT    = "5432"
    DB_NAME    = "fleetsec"
    DB_USER    = "fleetsec_app"
  }

  services = {
    api = {
      command = ["python", "-m", "fleetsec"]
      environment = merge(local.database_env, {
        DB_AUTH      = "iam"
        JWT_ISSUER   = var.jwt_issuer
        JWT_AUDIENCE = var.jwt_audience
        # Los documentos van dentro de la imagen, que se monta de solo lectura.
        DOCUMENTS_DIR = "/app/documents"
        # Vacío: sin salida a Internet, ningún webhook externo es alcanzable.
        WEBHOOK_ALLOWED_HOSTS = ""
        LOG_LEVEL             = "INFO"
        # Con CloudFront y ALB, el cliente es el penúltimo valor de
        # X-Forwarded-For. Solo con ALB, el último.
        TRUSTED_PROXY_HOPS = tostring(var.trusted_proxy_hops)
      })
      secrets = {
        JWT_SIGNING_KEY = aws_secretsmanager_secret.jwt.arn
        REDIS_URL       = var.redis_secret_arn
      }
      task_statements = [{
        Sid      = "ConnectAsAppUser"
        Effect   = "Allow"
        Action   = ["rds-db:connect"]
        Resource = ["arn:${var.partition}:rds-db:${var.region}:${var.account_id}:dbuser:${var.db_resource_id}/fleetsec_app"]
      }]
      health_check = {
        command     = ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${var.app_port}/health', timeout=2)"]
        interval    = 10
        timeout     = 3
        retries     = 5
        startPeriod = 20
      }
    }
    migrator = {
      command         = ["python", "-m", "fleetsec.migrate"]
      environment     = local.database_env
      secrets         = { DB_MASTER_SECRET = var.db_secret_arn }
      task_statements = []
      health_check    = null
    }
  }

  ecs_trust = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = var.account_id }
        ArnLike      = { "aws:SourceArn" = "arn:${var.partition}:ecs:${var.region}:${var.account_id}:*" }
      }
    }]
  })
}

resource "aws_ecr_repository" "app" {
  name                 = "${var.name_prefix}/app"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = var.ephemeral ? true : null

  image_scanning_configuration {
    scan_on_push = true
  }
  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = var.kms_key_arns.ecs
  }
}

# --- Clave JWT: efímera en Terraform y write-only en el recurso, nunca queda en el estado ---

ephemeral "random_password" "jwt" {
  length  = 64
  special = false
}

resource "aws_secretsmanager_secret" "jwt" {
  #checkov:skip=CKV2_AWS_57:Rotar la clave de firma invalida todas las sesiones. Se rota subiendo jwt_key_version, no por calendario
  name                    = "${var.name_prefix}/jwt-signing-key"
  description             = "Clave de firma JWT de la API"
  kms_key_id              = var.kms_key_arns.secrets
  recovery_window_in_days = var.ephemeral ? 0 : 30
}

resource "aws_secretsmanager_secret_version" "jwt" {
  secret_id                = aws_secretsmanager_secret.jwt.id
  secret_string_wo         = ephemeral.random_password.jwt.result
  secret_string_wo_version = var.jwt_key_version
}

# --- Roles ---

resource "aws_iam_role" "execution" {
  for_each = local.services

  name               = "${var.name_prefix}-${each.key}-execution"
  assume_role_policy = local.ecs_trust
}

resource "aws_iam_role_policy" "execution" {
  for_each = local.services

  name = "pull-and-log"
  role = aws_iam_role.execution[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # La API de ECR no admite permisos por recurso en esta acción.
        Sid      = "EcrLogin"
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = ["*"]
      },
      {
        Sid      = "PullOwnImage"
        Effect   = "Allow"
        Action   = ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
        Resource = [aws_ecr_repository.app.arn]
      },
      {
        Sid      = "WriteOwnLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = ["${aws_cloudwatch_log_group.service[each.key].arn}:*"]
      },
      {
        Sid      = "InjectOwnSecrets"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = values(each.value.secrets)
      },
      {
        Sid      = "DecryptOwnSecrets"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = [var.kms_key_arns.secrets]
      },
    ]
  })
}

resource "aws_iam_role" "task" {
  for_each = local.services

  name               = "${var.name_prefix}-${each.key}-task"
  assume_role_policy = local.ecs_trust
}

# migrator no llama a ninguna API de AWS: su task role queda sin permisos.
resource "aws_iam_role_policy" "task" {
  for_each = { for k, v in local.services : k => v if length(v.task_statements) > 0 }

  name = "least-privilege"
  role = aws_iam_role.task[each.key].id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value.task_statements
  })
}

# --- ECS ---

resource "aws_cloudwatch_log_group" "service" {
  for_each = local.services

  name              = "/${var.name_prefix}/ecs/${each.key}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arns.logs
}

resource "aws_ecs_cluster" "this" {
  name = var.name_prefix

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_ecs_task_definition" "this" {
  for_each = local.services

  family                   = "${var.name_prefix}-${each.key}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution[each.key].arn
  task_role_arn            = aws_iam_role.task[each.key].arn

  container_definitions = jsonencode([{
    name                   = each.key
    image                  = local.image
    essential              = true
    command                = each.value.command
    readonlyRootFilesystem = true
    privileged             = false
    user                   = "10001"
    linuxParameters        = { capabilities = { drop = ["ALL"] } }
    portMappings           = each.key == "api" ? [{ containerPort = var.app_port, protocol = "tcp" }] : []
    healthCheck            = each.value.health_check
    secrets                = [for k, arn in each.value.secrets : { name = k, valueFrom = arn }]
    environment            = [for k, v in each.value.environment : { name = k, value = v }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.service[each.key].name
        "awslogs-region"        = var.region
        "awslogs-stream-prefix" = each.key
      }
    }
  }])
}

resource "aws_ecs_service" "api" {
  name                   = "api"
  cluster                = aws_ecs_cluster.this.id
  task_definition        = aws_ecs_task_definition.this["api"].arn
  desired_count          = var.desired_count
  launch_type            = "FARGATE"
  enable_execute_command = false

  network_configuration {
    subnets          = var.subnet_ids
    security_groups  = var.security_group_ids
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = var.target_group_arn
    container_name   = "api"
    container_port   = var.app_port
  }

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
}
