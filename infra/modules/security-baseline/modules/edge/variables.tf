variable "name_prefix" {
  type = string
}

variable "vpc_id" {
  type = string
}

variable "public_subnet_ids" {
  type = list(string)
}

variable "alb_security_group_id" {
  type = string
}

variable "app_port" {
  type = number
}

variable "domain_name" {
  type = string
}

variable "origin_domain_name" {
  type = string
}

variable "certificate_arn" {
  type = string
}

variable "alb_web_acl_arn" {
  type = string
}

variable "cloudfront_web_acl_arn" {
  type = string
}

variable "access_logs_bucket_id" {
  type = string
}

variable "log_retention_days" {
  type = number
}

variable "logs_kms_key_arn" {
  type = string
}
