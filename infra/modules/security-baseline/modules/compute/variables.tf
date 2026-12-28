variable "name_prefix" {
  type = string
}

variable "account_id" {
  type = string
}

variable "partition" {
  type = string
}

variable "region" {
  type = string
}

variable "app_port" {
  type = number
}

variable "image_digest" {
  type = string
}

variable "jwt_key_version" {
  type = number
}

variable "kms_key_arns" {
  type = map(string)
}

variable "subnet_ids" {
  type = list(string)
}

variable "security_group_ids" {
  type = list(string)
}

variable "target_group_arn" {
  type = string
}

variable "db_address" {
  type = string
}

variable "db_resource_id" {
  type = string
}

variable "db_secret_arn" {
  type = string
}

variable "redis_secret_arn" {
  type = string
}

variable "jwt_issuer" {
  type = string
}

variable "jwt_audience" {
  type = string
}

variable "log_retention_days" {
  type = number
}

variable "desired_count" {
  description = "Tareas de la API."
  type        = number
  default     = 2
}

variable "trusted_proxy_hops" {
  description = "Proxies propios delante de la API."
  type        = number
  default     = 2
}

variable "ephemeral" {
  description = "Entorno desechable: permite destruirlo sin conservar nada."
  type        = bool
  default     = false
}
