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

variable "vpc_cidr" {
  type = string
}

variable "availability_zones" {
  type = list(string)
}

variable "app_port" {
  type = number
}

variable "cloudfront_prefix_list_id" {
  type = string
}

variable "flow_logs_bucket_arn" {
  type = string
}

variable "logs_kms_key_arn" {
  type = string
}

variable "log_retention_days" {
  type = number
}

variable "alb_ingress_description" {
  description = "Textos del SG del ALB. Cambian según quién esté en cloudfront_prefix_list_id."
  type        = object({ group = string, rule = string })
  default = {
    group = "Entrada HTTPS solo desde CloudFront"
    rule  = "HTTPS desde el prefix list gestionado de CloudFront"
  }
}

variable "endpoint_zones" {
  description = "Zonas con endpoints de interfaz. Sin valor, todas."
  type        = list(string)
  default     = null
}
