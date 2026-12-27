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

variable "regions" {
  type = set(string)
}

variable "artifacts_bucket_id" {
  type = string
}

variable "threat_intel_content" {
  type = string
}

variable "alerts_topic_arn" {
  type = string
}
