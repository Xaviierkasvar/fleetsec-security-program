variable "name_prefix" {
  type = string
}

variable "account_id" {
  type = string
}

variable "trail_name" {
  type = string
}

variable "evidence_bucket_id" {
  type = string
}

variable "data_bucket_arn" {
  type = string
}

variable "kms_key_arns" {
  type = map(string)
}

variable "log_retention_days" {
  type = number
}

variable "alert_emails" {
  type = set(string)
}

variable "multi_region" {
  description = "Trail en todas las regiones."
  type        = bool
  default     = true
}
