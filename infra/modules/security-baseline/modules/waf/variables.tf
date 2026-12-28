variable "name" {
  type = string
}

variable "scope" {
  type = string

  validation {
    condition     = contains(["CLOUDFRONT", "REGIONAL"], var.scope)
    error_message = "scope debe ser CLOUDFRONT o REGIONAL."
  }
}

variable "allowed_countries" {
  type = list(string)
}

variable "geo_exception_cidrs" {
  type = list(string)
}

variable "log_retention_days" {
  type = number
}

variable "logs_kms_key_arn" {
  type = string
}

variable "behind_cloudfront" {
  description = "En REGIONAL, si el tráfico llega a través de CloudFront."
  type        = bool
  default     = true
}
