variable "environment" {
  description = "Entorno. Forma el prefijo fleetsec-<entorno>."
  type        = string
}

variable "account_id" {
  description = "Cuenta AWS. Es variable para no consultar la API durante el plan."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id debe tener 12 dígitos."
  }
}

variable "partition" {
  description = "Partición AWS."
  type        = string
  default     = "aws"
}

variable "region" {
  description = "Región principal. CloudFront exige que su WAF, certificado y registros estén en us-east-1."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = var.region == "us-east-1"
    error_message = "La región principal debe ser us-east-1."
  }
}

variable "vpc_cidr" {
  description = "Rango de la VPC. Debe ser /16."
  type        = string
  default     = "10.0.0.0/16"

  validation {
    condition     = can(cidrnetmask(var.vpc_cidr)) && endswith(var.vpc_cidr, "/16")
    error_message = "vpc_cidr debe ser un /16 válido."
  }
}

variable "availability_zones" {
  description = "Zonas de disponibilidad, mínimo dos."
  type        = list(string)

  validation {
    condition     = length(distinct(var.availability_zones)) >= 2 && length(var.availability_zones) <= 10
    error_message = "Se requieren entre 2 y 10 zonas distintas."
  }
}

variable "app_port" {
  description = "Puerto de la API."
  type        = number
  default     = 8000
}

variable "cloudfront_prefix_list_id" {
  description = "Prefix list com.amazonaws.global.cloudfront.origin-facing de la región."
  type        = string
}

variable "domain_name" {
  description = "Dominio público de la API."
  type        = string
}

variable "origin_domain_name" {
  description = "Nombre DNS del ALB, cubierto por el certificado."
  type        = string
}

variable "certificate_arn" {
  description = "Certificado ACM en us-east-1 para CloudFront y el ALB."
  type        = string
}

variable "image_digest" {
  description = "Digest de la imagen en el ECR propio. No se admiten etiquetas."
  type        = string

  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.image_digest))
    error_message = "image_digest debe ser sha256:<64 hex>."
  }
}

variable "jwt_key_version" {
  description = "Incrementar para rotar la clave de firma JWT."
  type        = number
  default     = 1
}

variable "db_instance_class" {
  description = "Clase de la instancia RDS."
  type        = string
  default     = "db.m7g.large"
}

variable "db_secret_rotation_days" {
  description = "Rotación de la credencial maestra de RDS."
  type        = number
  default     = 30

  validation {
    condition     = var.db_secret_rotation_days >= 1 && var.db_secret_rotation_days <= 30
    error_message = "La rotación no puede superar 30 días."
  }
}

variable "db_manage_ssl_parameter" {
  description = "Declara ssl=1 además de rds.force_ssl=1. Desactivar si la API de RDS lo rechaza."
  type        = bool
  default     = true
}

variable "cache_node_type" {
  description = "Tipo de nodo de ElastiCache."
  type        = string
  default     = "cache.t4g.small"
}

variable "cache_token_version" {
  description = "Incrementar para rotar el token de Valkey en ElastiCache y en Secrets Manager a la vez."
  type        = number
  default     = 1
}

variable "object_lock_days" {
  description = "Retención COMPLIANCE de evidencias. IRREVERSIBLE: nadie, ni root, borra antes del vencimiento."
  type        = number
  default     = 365

  validation {
    condition     = var.object_lock_days >= 90 && var.object_lock_days <= 3650
    error_message = "La retención debe estar entre 90 y 3650 días."
  }
}

variable "log_retention_days" {
  description = "Retención de los grupos de CloudWatch Logs."
  type        = number
  default     = 365
}

variable "alert_emails" {
  description = "Correos suscritos a las alertas de seguridad."
  type        = set(string)
  default     = []
}

variable "security_regions" {
  description = "Regiones con GuardDuty, AWS Config, Access Analyzer, IMDSv2 y cifrado EBS por defecto. Por omisión, las habilitadas en toda cuenta. Añadir las regiones opt-in activadas."
  type        = set(string)
  default = [
    "us-east-1", "us-east-2", "us-west-1", "us-west-2", "ca-central-1", "sa-east-1",
    "eu-central-1", "eu-west-1", "eu-west-2", "eu-west-3", "eu-north-1",
    "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1", "ap-southeast-1", "ap-southeast-2",
  ]

  validation {
    condition     = contains(var.security_regions, "us-east-1")
    error_message = "Debe incluir la región principal us-east-1."
  }
}

variable "threat_intel_content" {
  description = "Contenido del Threat Intel Set: una IP o CIDR por línea."
  type        = string

  validation {
    condition = alltrue([
      for l in split("\n", trimspace(var.threat_intel_content)) :
      can(cidrhost(strcontains(l, "/") ? l : "${l}/32", 0))
    ])
    error_message = "Cada línea debe ser una IPv4 o un CIDR, sin comentarios."
  }
}

variable "allowed_countries" {
  description = "Países admitidos por el WAF."
  type        = list(string)
  default     = ["CO", "PE", "US"]
}

variable "geo_exception_cidrs" {
  description = "CIDR exentos de la restricción geográfica. Cada uno requiere ticket con vencimiento."
  type        = list(string)
  default     = []
}

variable "create_scp" {
  description = "Crea la SCP. Solo funciona desde la cuenta de administración de AWS Organizations."
  type        = bool
  default     = true
}

variable "scp_target_ids" {
  description = "OU o cuentas a las que se adjunta la SCP."
  type        = set(string)
  default     = []
}

variable "security_admin_role_arns" {
  description = "Roles exentos de la SCP. Deben exigir MFA y uso excepcional."
  type        = list(string)
}
