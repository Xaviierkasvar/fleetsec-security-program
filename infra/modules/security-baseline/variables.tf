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
    condition     = var.region == "us-east-1" || !var.enable_cloudfront
    error_message = "La región principal debe ser us-east-1 si se usa CloudFront."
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
  description = "Prefix list com.amazonaws.global.cloudfront.origin-facing de la región. Obligatorio con CloudFront."
  type        = string
  default     = null

  validation {
    condition     = var.cloudfront_prefix_list_id != null || !var.enable_cloudfront
    error_message = "cloudfront_prefix_list_id es obligatorio con CloudFront."
  }
}

variable "domain_name" {
  description = "Dominio público de la API."
  type        = string
}

variable "origin_domain_name" {
  description = "Nombre DNS del ALB, cubierto por el certificado. Obligatorio con CloudFront."
  type        = string
  default     = null

  validation {
    condition     = var.origin_domain_name != null || !var.enable_cloudfront
    error_message = "origin_domain_name es obligatorio con CloudFront."
  }
}

variable "certificate_arn" {
  description = "Certificado ACM de la región principal, para el ALB y CloudFront."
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
    condition = (
      var.object_lock_days <= 3650 &&
      (var.object_lock_days >= 90 || (var.allow_short_object_lock && var.object_lock_days >= 1))
    )
    error_message = "La retención debe estar entre 90 y 3650 días."
  }
}

variable "allow_short_object_lock" {
  description = "Admite object_lock_days menor de 90. Solo en entornos desechables."
  type        = bool
  default     = false

  validation {
    condition     = !var.allow_short_object_lock || var.ephemeral_environment
    error_message = "allow_short_object_lock exige ephemeral_environment."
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
    condition     = contains(var.security_regions, var.region)
    error_message = "Debe incluir la región principal."
  }
}

variable "threat_intel_content" {
  description = "Contenido del Threat Intel Set: una IP o CIDR por línea. Obligatorio con GuardDuty."
  type        = string
  default     = null

  validation {
    condition     = var.threat_intel_content != null || !var.enable_guardduty
    error_message = "threat_intel_content es obligatorio con GuardDuty."
  }
  validation {
    condition = var.threat_intel_content == null || alltrue([
      for l in split("\n", trimspace(coalesce(var.threat_intel_content, "192.0.2.1"))) :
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
  description = "OU o cuentas a las que se adjunta la SCP. Sin destino, la SCP se crea pero no protege nada."
  type        = set(string)
  default     = []
}

variable "security_admin_role_arns" {
  description = "Roles exentos de la SCP. Deben exigir MFA y uso excepcional."
  type        = list(string)
}

# --- Interruptores ---
# Los valores por defecto describen el entorno completo. Cada interruptor cubre
# una restricción de la cuenta o un entorno desechable, y se declara en el entorno.

variable "enable_cloudfront" {
  description = "CloudFront con su WAF. Sin él, el ALB solo atiende a allowed_client_cidrs."
  type        = bool
  default     = true
}

variable "allowed_client_cidrs" {
  description = "Clientes que llegan al ALB cuando no hay CloudFront. IPv4, /24 o más específico."
  type        = list(string)
  default     = []

  validation {
    condition     = var.enable_cloudfront || length(var.allowed_client_cidrs) > 0
    error_message = "Sin CloudFront hay que declarar allowed_client_cidrs."
  }

  validation {
    condition     = alltrue([for c in var.allowed_client_cidrs : can(cidrnetmask(c)) && try(tonumber(split("/", c)[1]) >= 24, false)])
    error_message = "Cada CIDR debe ser IPv4 y /24 o más específico. No se admite 0.0.0.0/0."
  }
}

variable "enable_guardduty" {
  description = "GuardDuty en security_regions, con sus avisos."
  type        = bool
  default     = true
}

variable "enable_security_hub" {
  description = "Security Hub con FSBP y CIS v1.4."
  type        = bool
  default     = true
}

variable "enable_access_analyzer" {
  description = "Analizador de acceso externo en security_regions."
  type        = bool
  default     = true
}

variable "trail_multi_region" {
  description = "CloudTrail en todas las regiones. Con false no llegan los eventos de IAM, que se registran en us-east-1."
  type        = bool
  default     = true
}

variable "create_config_service_linked_role" {
  description = "Crea AWSServiceRoleForConfig. Desactivar si la cuenta ya lo tiene."
  type        = bool
  default     = true
}

variable "interface_endpoint_zones" {
  description = "Zonas con endpoints de interfaz. Sin valor, todas. Se cobran por zona."
  type        = list(string)
  default     = null
}

variable "api_desired_count" {
  description = "Tareas de la API. 0 hasta que existan la imagen y el esquema."
  type        = number
  default     = 2
}

variable "db_allocated_storage" {
  description = "Almacenamiento inicial de RDS en GB."
  type        = number
  default     = 100
}

variable "db_max_allocated_storage" {
  description = "Tope del autoescalado de RDS en GB. 0 lo desactiva."
  type        = number
  default     = 500
}

variable "db_multi_az" {
  description = "Réplica síncrona de RDS en otra zona."
  type        = bool
  default     = true

  validation {
    condition     = var.db_multi_az || var.ephemeral_environment
    error_message = "Solo un entorno desechable puede prescindir de Multi-AZ."
  }
}

variable "db_backup_retention_days" {
  description = "Días de copias automáticas de RDS."
  type        = number
  default     = 7

  validation {
    condition     = var.db_backup_retention_days >= (var.ephemeral_environment ? 1 : 7) && var.db_backup_retention_days <= 35
    error_message = "Las copias deben conservarse entre 7 y 35 días, o desde 1 en un entorno desechable."
  }
}

variable "ephemeral_environment" {
  description = "Entorno desechable: sin protección de borrado ni snapshot final, buckets y ECR vaciables, secretos sin ventana y CMK con 7 días."
  type        = bool
  default     = false
}
