terraform {
  required_version = "~> 1.17"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.75.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "3.9.1"
    }
  }

  # En un entorno real: backend "s3" con CMK, versionado y bloqueo nativo.
  # El estado contiene la cabecera X-Origin-Verify, así que se trata como secreto.
}

# Credenciales ficticias y validaciones omitidas: el plan no contacta con AWS.
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "demo"
  secret_key                  = "demo"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true

  default_tags {
    tags = {
      Project     = "FleetSec"
      Environment = "demo"
      ManagedBy   = "Terraform"
    }
  }
}

module "security_baseline" {
  source = "../../modules/security-baseline"

  environment        = "demo"
  account_id         = "123456789012"
  availability_zones = ["us-east-1a", "us-east-1b"]

  # Valores de ejemplo. En real salen del inventario de la cuenta.
  cloudfront_prefix_list_id = "pl-00000000000000000"
  domain_name               = "api.fleetsec.example"
  origin_domain_name        = "origin.fleetsec.example"
  certificate_arn           = "arn:aws:acm:us-east-1:123456789012:certificate/00000000-0000-0000-0000-000000000000"
  image_digest              = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
  alert_emails              = ["security@fleetsec.example"]
  security_admin_role_arns  = ["arn:aws:iam::123456789012:role/fleetsec-security-admin"]
  scp_target_ids            = ["ou-examplerootid111-exampleouid111"]
  threat_intel_content      = file("${path.module}/../../../ir/threat-intel/fleetsec-threat-intel-set.txt")
}
