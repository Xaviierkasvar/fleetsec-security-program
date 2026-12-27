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
