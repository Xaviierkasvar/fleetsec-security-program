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

variable "trail_name" {
  type = string
}

variable "kms_key_arns" {
  type = map(string)
}

variable "object_lock_days" {
  type = number
}

variable "ephemeral" {
  description = "Entorno desechable: permite destruirlo sin conservar nada."
  type        = bool
  default     = false
}
