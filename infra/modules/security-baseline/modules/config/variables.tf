variable "name_prefix" {
  type = string
}

variable "bucket_id" {
  type = string
}

variable "kms_key_arn" {
  type = string
}

variable "region" {
  type = string
}

variable "regions" {
  type = set(string)
}

variable "service_linked_role_arn" {
  description = "ARN del rol vinculado si la cuenta ya lo tiene. Sin valor, se crea."
  type        = string
  default     = null
}

variable "excluded_rules" {
  description = "Reglas sin sentido en este entorno, porque su servicio no está disponible."
  type        = set(string)
  default     = []
}
