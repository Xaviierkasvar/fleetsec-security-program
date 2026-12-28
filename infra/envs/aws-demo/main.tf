# Despliegue real y desechable en una cuenta AWS de plan gratuito. Difiere de
# envs/demo solo en lo que esa cuenta no admite y en poder destruirse entero.
# Se opera con infra/scripts/aws-demo.sh, no con terraform directamente.

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.75.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "3.9.1"
    }
  }

  # El script fija la ruta fuera del repositorio. El estado no contiene
  # contraseñas ni claves, pero sí el ID de cuenta y la IP del operador.
  backend "local" {}
}

locals {
  # La cuenta solo admite esta región.
  region      = "us-east-2"
  zones       = ["us-east-2a", "us-east-2b"]
  domain_name = "api.fleetsec.example"
}

provider "aws" {
  region = local.region

  # Impide aplicar en otra cuenta aunque el perfil esté mal configurado.
  allowed_account_ids = var.offline ? null : [var.account_id]

  # Solo para validar, probar y estimar el costo sin cuenta.
  access_key                  = var.offline ? "demo" : null
  secret_key                  = var.offline ? "demo" : null
  skip_credentials_validation = var.offline
  skip_requesting_account_id  = var.offline
  skip_metadata_api_check     = true

  default_tags {
    tags = {
      Project     = "FleetSec"
      Environment = "aws-demo"
      ManagedBy   = "Terraform"
    }
  }
}

# Autofirmado: no hay un dominio propio que validar. La clave va en un argumento
# write-only, así que no queda ni en el plan ni en el estado.
resource "aws_acm_certificate" "alb" {
  certificate_body       = file(var.certificate_file)
  private_key_wo         = file(var.private_key_file)
  private_key_wo_version = 1

  lifecycle {
    create_before_destroy = true
  }
}

module "security_baseline" {
  #checkov:skip=CKV_AWS_293:Entorno desechable. down debe poder borrar RDS
  #checkov:skip=CKV_AWS_150:Entorno desechable. down debe poder borrar el ALB
  #checkov:skip=CKV_AWS_67:El plan gratuito de AWS no admite funciones multirregión
  source = "../../modules/security-baseline"

  environment        = "aws-demo"
  account_id         = var.account_id
  region             = local.region
  availability_zones = local.zones
  domain_name        = local.domain_name
  certificate_arn    = aws_acm_certificate.alb.arn
  alert_emails       = var.alert_emails

  # --- La cuenta no lo admite ---
  security_regions         = [local.region]
  enable_cloudfront        = false # WAF con CloudFront bloqueado
  enable_guardduty         = false
  enable_security_hub      = false
  enable_access_analyzer   = false
  create_scp               = false # Organizations bloqueado
  security_admin_role_arns = []
  trail_multi_region       = var.trail_multi_region

  create_config_service_linked_role = var.create_config_service_linked_role

  # --- Entrada directa al ALB ---
  allowed_client_cidrs = var.allowed_client_cidrs

  # --- Desechable ---
  ephemeral_environment   = true
  allow_short_object_lock = true
  object_lock_days        = 1

  # --- Tamaños mínimos. RDS y Valkey conservan la réplica en otra zona ---
  db_instance_class        = "db.t4g.micro"
  db_allocated_storage     = 20
  db_max_allocated_storage = 0
  db_multi_az              = var.db_multi_az
  db_backup_retention_days = var.db_backup_retention_days
  db_manage_ssl_parameter  = var.db_manage_ssl_parameter
  cache_node_type          = "cache.t4g.micro"
  interface_endpoint_zones = [local.zones[0]]

  # --- Etapas: infraestructura, imagen y servicio ---
  image_digest      = coalesce(var.image_digest, format("sha256:%064d", 0))
  api_desired_count = var.api_enabled ? 2 : 0
}
