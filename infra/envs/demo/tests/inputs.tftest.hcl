# Entradas inseguras: la validación debe rechazarlas.

mock_provider "aws" {}

variables {
  environment               = "test"
  account_id                = "123456789012"
  availability_zones        = ["us-east-1a", "us-east-1b"]
  cloudfront_prefix_list_id = "pl-00000000000000000"
  domain_name               = "api.fleetsec.example"
  origin_domain_name        = "origin.fleetsec.example"
  certificate_arn           = "arn:aws:acm:us-east-1:123456789012:certificate/00000000-0000-0000-0000-000000000000"
  image_digest              = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
  security_admin_role_arns  = ["arn:aws:iam::123456789012:role/admin"]
  threat_intel_content      = "192.0.2.1"
}

run "rechaza_una_sola_zona" {
  command = plan
  module {
    source = "../../modules/security-baseline"
  }
  variables {
    availability_zones = ["us-east-1a"]
  }
  expect_failures = [var.availability_zones]
}

run "rechaza_imagen_por_etiqueta" {
  command = plan
  module {
    source = "../../modules/security-baseline"
  }
  variables {
    image_digest = "latest"
  }
  expect_failures = [var.image_digest]
}

run "rechaza_rotacion_mayor_a_30_dias" {
  command = plan
  module {
    source = "../../modules/security-baseline"
  }
  variables {
    db_secret_rotation_days = 90
  }
  expect_failures = [var.db_secret_rotation_days]
}

run "rechaza_lista_de_amenazas_mal_formada" {
  command = plan
  module {
    source = "../../modules/security-baseline"
  }
  variables {
    threat_intel_content = "192.0.2.1 # comentario"
  }
  expect_failures = [var.threat_intel_content]
}
