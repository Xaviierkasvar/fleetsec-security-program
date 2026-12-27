variable "name_prefix" {
  type = string
}

variable "partition" {
  type = string
}

variable "regions" {
  type = set(string)
}

variable "create_scp" {
  type = bool
}

variable "scp_target_ids" {
  type = set(string)
}

variable "security_admin_role_arns" {
  type = list(string)
}
