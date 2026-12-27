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
