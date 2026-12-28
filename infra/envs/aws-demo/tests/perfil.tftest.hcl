# Entradas inseguras y partes del perfil que el plan no muestra resueltas.

mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/mock" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-2:123456789012:log-group:aws-waf-logs-mock" }
  }
  mock_resource "aws_ecr_repository" {
    defaults = {
      arn            = "arn:aws:ecr:us-east-2:123456789012:repository/mock"
      repository_url = "123456789012.dkr.ecr.us-east-2.amazonaws.com/mock"
    }
  }
  mock_resource "aws_secretsmanager_secret" {
    defaults = { arn = "arn:aws:secretsmanager:us-east-2:123456789012:secret:mock" }
  }
  mock_resource "aws_ecs_task_definition" {
    defaults = { arn = "arn:aws:ecs:us-east-2:123456789012:task-definition/mock:1" }
  }
  mock_resource "aws_lb" {
    defaults = {
      arn      = "arn:aws:elasticloadbalancing:us-east-2:123456789012:loadbalancer/app/mock/0000000000000000"
      dns_name = "mock.us-east-2.elb.amazonaws.com"
    }
  }
  mock_resource "aws_lb_listener" {
    defaults = { arn = "arn:aws:elasticloadbalancing:us-east-2:123456789012:listener/app/mock/0000000000000000/0000000000000000" }
  }
  mock_resource "aws_lb_target_group" {
    defaults = { arn = "arn:aws:elasticloadbalancing:us-east-2:123456789012:targetgroup/mock/0000000000000000" }
  }
}

variables {
  account_id           = "123456789012"
  allowed_client_cidrs = ["203.0.113.10/32"]
  # Cualquier archivo legible: el proveedor simulado no valida el PEM.
  certificate_file = "main.tf"
  private_key_file = "main.tf"

  # Comunes a los submódulos
  name_prefix        = "fleetsec-test"
  partition          = "aws"
  region             = "us-east-2"
  app_port           = 8000
  log_retention_days = 365
  ephemeral          = true
  kms_key_arns = {
    ecs     = "arn:aws:kms:us-east-2:123456789012:key/ecs"
    secrets = "arn:aws:kms:us-east-2:123456789012:key/secrets"
    logs    = "arn:aws:kms:us-east-2:123456789012:key/logs"
  }
}

run "rechaza_internet" {
  command = plan
  variables {
    allowed_client_cidrs = ["0.0.0.0/0"]
  }
  expect_failures = [var.allowed_client_cidrs]
}

run "rechaza_internet_partido_en_dos" {
  command = plan
  variables {
    allowed_client_cidrs = ["0.0.0.0/1", "128.0.0.0/1"]
  }
  expect_failures = [var.allowed_client_cidrs]
}

run "rechaza_ipv6_sin_limite" {
  command = plan
  variables {
    allowed_client_cidrs = ["::/0"]
  }
  expect_failures = [var.allowed_client_cidrs]
}

run "rechaza_lista_vacia" {
  command = plan
  variables {
    allowed_client_cidrs = []
  }
  expect_failures = [var.allowed_client_cidrs]
}

run "rechaza_api_sin_imagen" {
  command = plan
  variables {
    api_enabled = true
  }
  expect_failures = [var.api_enabled]
}

# El módulo sigue exigiendo 90 días a quien no pida la excepción.
run "conserva_90_dias_por_defecto" {
  command = plan
  module {
    source = "../../modules/security-baseline"
  }
  variables {
    environment              = "test"
    availability_zones       = ["us-east-2a", "us-east-2b"]
    security_regions         = ["us-east-2"]
    domain_name              = "api.fleetsec.example"
    certificate_arn          = "arn:aws:acm:us-east-2:123456789012:certificate/00000000-0000-0000-0000-000000000000"
    image_digest             = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    security_admin_role_arns = []
    enable_cloudfront        = false
    enable_guardduty         = false
    ephemeral_environment    = true
    object_lock_days         = 1
  }
  expect_failures = [var.object_lock_days]
}

run "excepcion_solo_en_entorno_desechable" {
  command = plan
  module {
    source = "../../modules/security-baseline"
  }
  variables {
    environment              = "test"
    availability_zones       = ["us-east-2a", "us-east-2b"]
    security_regions         = ["us-east-2"]
    domain_name              = "api.fleetsec.example"
    certificate_arn          = "arn:aws:acm:us-east-2:123456789012:certificate/00000000-0000-0000-0000-000000000000"
    image_digest             = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    security_admin_role_arns = []
    enable_cloudfront        = false
    enable_guardduty         = false
    allow_short_object_lock  = true
    object_lock_days         = 1
  }
  expect_failures = [var.allow_short_object_lock]
}

run "un_solo_proxy" {
  module {
    source = "../../modules/security-baseline/modules/compute"
  }
  variables {
    image_digest       = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    jwt_key_version    = 1
    subnet_ids         = ["subnet-a", "subnet-b"]
    security_group_ids = ["sg-app"]
    target_group_arn   = "arn:aws:elasticloadbalancing:us-east-2:123456789012:targetgroup/mock/0000000000000000"
    db_address         = "db.example"
    db_resource_id     = "db-MOCK"
    db_secret_arn      = "arn:aws:secretsmanager:us-east-2:123456789012:secret:rds!db-mock"
    redis_secret_arn   = "arn:aws:secretsmanager:us-east-2:123456789012:secret:redis"
    jwt_issuer         = "https://api.example"
    jwt_audience       = "api"
    trusted_proxy_hops = 1
  }
  assert {
    condition = anytrue([
      for e in jsondecode(aws_ecs_task_definition.this["api"].container_definitions)[0].environment :
      e.name == "TRUSTED_PROXY_HOPS" && e.value == "1"
    ])
    error_message = "Sin CloudFront, la API debe confiar en un solo proxy."
  }
}

run "alb_directo" {
  module {
    source = "../../modules/security-baseline/modules/edge"
  }
  variables {
    enable_cloudfront      = false
    vpc_id                 = "vpc-mock"
    public_subnet_ids      = ["subnet-a", "subnet-b"]
    alb_security_group_id  = "sg-alb"
    domain_name            = "api.fleetsec.example"
    origin_domain_name     = null
    certificate_arn        = "arn:aws:acm:us-east-2:123456789012:certificate/00000000-0000-0000-0000-000000000000"
    alb_web_acl_arn        = "arn:aws:wafv2:us-east-2:123456789012:regional/webacl/mock/00000000-0000-0000-0000-000000000000"
    cloudfront_web_acl_arn = null
    access_logs_bucket_id  = "mock"
    logs_kms_key_arn       = "arn:aws:kms:us-east-2:123456789012:key/logs"
  }
  assert {
    condition = (
      aws_lb_listener.https.default_action[0].type == "fixed-response" &&
      aws_lb_listener.https.default_action[0].fixed_response[0].status_code == "403" &&
      aws_lb_listener.https.protocol == "HTTPS" &&
      length(aws_lb_listener_rule.direct) == 1 && length(aws_cloudfront_distribution.this) == 0
    )
    error_message = "El ALB debe servir solo HTTPS, sin CloudFront y con 403 por defecto."
  }
}
