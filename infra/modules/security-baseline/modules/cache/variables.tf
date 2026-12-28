variable "name_prefix" {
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

variable "node_type" {
  type = string
}

variable "token_version" {
  type = number
}

variable "ephemeral" {
  description = "Entorno desechable: permite destruirlo sin conservar nada."
  type        = bool
  default     = false
}
