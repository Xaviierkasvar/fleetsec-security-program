variable "name_prefix" {
  type = string
}

variable "account_id" {
  type = string
}

variable "partition" {
  type = string
}

variable "ephemeral" {
  description = "Entorno desechable: permite destruirlo sin conservar nada."
  type        = bool
  default     = false
}
