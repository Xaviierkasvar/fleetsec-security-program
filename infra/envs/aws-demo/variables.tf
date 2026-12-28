variable "account_id" {
  description = "Cuenta de destino. Sin valor en el repositorio."
  type        = string
}

variable "allowed_client_cidrs" {
  description = "Únicas direcciones que llegan al ALB. IPv4, /24 o más específico."
  type        = list(string)
  nullable    = false

  validation {
    condition = length(var.allowed_client_cidrs) > 0 && alltrue([
      for c in var.allowed_client_cidrs : can(cidrnetmask(c)) && try(tonumber(split("/", c)[1]) >= 24, false)
    ])
    error_message = "Declara al menos un CIDR IPv4 /24 o más específico. No se admite 0.0.0.0/0."
  }
}

variable "certificate_file" {
  description = "Certificado autofirmado en PEM. Lo genera aws-demo.sh fuera del repositorio."
  type        = string
}

variable "private_key_file" {
  description = "Clave del certificado en PEM. Lo genera aws-demo.sh fuera del repositorio."
  type        = string
}

variable "alert_emails" {
  description = "Correos suscritos a las alarmas. Cada uno debe confirmar la suscripción."
  type        = set(string)
  default     = []
}

variable "image_digest" {
  description = "Digest de la imagen subida a ECR. Sin valor hasta push-image."
  type        = string
  default     = null
}

variable "api_enabled" {
  description = "Arranca la API. Exige la imagen en ECR y el esquema creado por migrator."
  type        = bool
  default     = false

  validation {
    condition     = !var.api_enabled || var.image_digest != null
    error_message = "api_enabled exige image_digest."
  }
}

variable "create_config_service_linked_role" {
  description = "false si la cuenta ya tiene AWSServiceRoleForConfig. Lo decide aws-demo.sh."
  type        = bool
  default     = true
}

variable "trail_multi_region" {
  description = "El plan gratuito no admite funciones multirregión. Con false, el trail no recibe los eventos de IAM."
  type        = bool
  default     = false
}

variable "db_multi_az" {
  description = "Alternativa si el plan gratuito rechaza Multi-AZ en RDS."
  type        = bool
  default     = true
}

variable "db_backup_retention_days" {
  description = "Copias de RDS. Hay informes públicos de que el plan gratuito rechaza más de 1 día."
  type        = number
  default     = 1
}

variable "db_manage_ssl_parameter" {
  description = "Declara también ssl=1. Con false, rds.force_ssl=1 sigue exigiendo TLS."
  type        = bool
  default     = false
}

variable "offline" {
  description = "Planifica sin cuenta, con credenciales ficticias. Nunca para aplicar."
  type        = bool
  default     = false
}
