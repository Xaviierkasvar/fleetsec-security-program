variable "name_prefix" {
  type = string
}

variable "account_id" {
  type = string
}

variable "partition" {
  type = string
}

variable "subnet_ids" {
  type = list(string)
}

variable "security_group_ids" {
  type = list(string)
}

variable "kms_key_arns" {
  type = map(string)
}

variable "instance_class" {
  type = string
}

variable "rotation_days" {
  type = number
}

variable "manage_ssl_parameter" {
  type = bool
}

variable "allocated_storage" {
  description = "Almacenamiento inicial en GB."
  type        = number
  default     = 100
}

variable "max_allocated_storage" {
  description = "Tope del autoescalado de almacenamiento en GB. 0 lo desactiva."
  type        = number
  default     = 500
}

variable "multi_az" {
  description = "Réplica síncrona en otra zona."
  type        = bool
  default     = true
}

variable "backup_retention_days" {
  description = "Días de copias automáticas."
  type        = number
  default     = 7
}

variable "ephemeral" {
  description = "Entorno desechable: permite destruirlo sin conservar nada."
  type        = bool
  default     = false
}
