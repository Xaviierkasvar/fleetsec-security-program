locals {
  name_prefix = "fleetsec-${var.environment}"
  trail_name  = "${local.name_prefix}-trail"
}

module "kms" {
  source = "./modules/kms"

  name_prefix = local.name_prefix
  account_id  = var.account_id
  partition   = var.partition
  ephemeral   = var.ephemeral_environment
}

module "iam" {
  source = "./modules/iam"

  name_prefix              = local.name_prefix
  partition                = var.partition
  regions                  = var.security_regions
  create_scp               = var.create_scp
  scp_target_ids           = var.scp_target_ids
  security_admin_role_arns = var.security_admin_role_arns
  enable_access_analyzer   = var.enable_access_analyzer
}

module "storage" {
  source = "./modules/storage"

  name_prefix      = local.name_prefix
  account_id       = var.account_id
  partition        = var.partition
  region           = var.region
  trail_name       = local.trail_name
  kms_key_arns     = module.kms.key_arns
  object_lock_days = var.object_lock_days
  ephemeral        = var.ephemeral_environment
}

# Sin CloudFront, esta lista ocupa el lugar de la suya: el SG del ALB sigue
# aceptando solo un prefix list, nunca un CIDR suelto.
resource "aws_ec2_managed_prefix_list" "clients" {
  count = var.enable_cloudfront ? 0 : 1

  name           = "${local.name_prefix}-clients"
  address_family = "IPv4"
  max_entries    = length(var.allowed_client_cidrs)

  dynamic "entry" {
    for_each = var.allowed_client_cidrs
    content {
      cidr        = entry.value
      description = "Cliente autorizado"
    }
  }
}

module "network" {
  source = "./modules/network"

  name_prefix               = local.name_prefix
  account_id                = var.account_id
  partition                 = var.partition
  region                    = var.region
  vpc_cidr                  = var.vpc_cidr
  availability_zones        = var.availability_zones
  app_port                  = var.app_port
  cloudfront_prefix_list_id = var.enable_cloudfront ? var.cloudfront_prefix_list_id : aws_ec2_managed_prefix_list.clients[0].id
  flow_logs_bucket_arn      = module.storage.bucket_arns["evidence"]
  logs_kms_key_arn          = module.kms.key_arns["logs"]
  log_retention_days        = var.log_retention_days
  endpoint_zones            = var.interface_endpoint_zones

  alb_ingress_description = var.enable_cloudfront ? {
    group = "Entrada HTTPS solo desde CloudFront"
    rule  = "HTTPS desde el prefix list gestionado de CloudFront"
    } : {
    group = "Entrada HTTPS solo desde los clientes autorizados"
    rule  = "HTTPS desde la lista de clientes autorizados"
  }
}

module "database" {
  source = "./modules/database"

  name_prefix           = local.name_prefix
  account_id            = var.account_id
  partition             = var.partition
  subnet_ids            = module.network.subnet_ids["data"]
  security_group_ids    = [module.network.security_group_ids["data"]]
  kms_key_arns          = module.kms.key_arns
  instance_class        = var.db_instance_class
  rotation_days         = var.db_secret_rotation_days
  manage_ssl_parameter  = var.db_manage_ssl_parameter
  allocated_storage     = var.db_allocated_storage
  max_allocated_storage = var.db_max_allocated_storage
  multi_az              = var.db_multi_az
  backup_retention_days = var.db_backup_retention_days
  ephemeral             = var.ephemeral_environment
}

module "cache" {
  source = "./modules/cache"

  name_prefix        = local.name_prefix
  subnet_ids         = module.network.subnet_ids["data"]
  security_group_ids = [module.network.security_group_ids["cache"]]
  kms_key_arns       = module.kms.key_arns
  node_type          = var.cache_node_type
  token_version      = var.cache_token_version
  ephemeral          = var.ephemeral_environment
}

module "waf" {
  source = "./modules/waf"
  for_each = {
    for k, scope in { cloudfront = "CLOUDFRONT", alb = "REGIONAL" } : k => scope
    if k == "alb" || var.enable_cloudfront
  }

  name                = "${local.name_prefix}-${each.key}"
  scope               = each.value
  allowed_countries   = var.allowed_countries
  geo_exception_cidrs = var.geo_exception_cidrs
  log_retention_days  = var.log_retention_days
  logs_kms_key_arn    = module.kms.key_arns["logs"]
  behind_cloudfront   = var.enable_cloudfront
}

module "edge" {
  source = "./modules/edge"

  name_prefix            = local.name_prefix
  vpc_id                 = module.network.vpc_id
  public_subnet_ids      = module.network.subnet_ids["public"]
  alb_security_group_id  = module.network.security_group_ids["alb"]
  app_port               = var.app_port
  domain_name            = var.domain_name
  origin_domain_name     = var.origin_domain_name
  certificate_arn        = var.certificate_arn
  alb_web_acl_arn        = module.waf["alb"].web_acl_arn
  cloudfront_web_acl_arn = try(module.waf["cloudfront"].web_acl_arn, null)
  access_logs_bucket_id  = module.storage.bucket_ids["access-logs"]
  log_retention_days     = var.log_retention_days
  logs_kms_key_arn       = module.kms.key_arns["logs"]
  enable_cloudfront      = var.enable_cloudfront
  ephemeral              = var.ephemeral_environment
}

module "compute" {
  source = "./modules/compute"

  name_prefix        = local.name_prefix
  account_id         = var.account_id
  partition          = var.partition
  region             = var.region
  app_port           = var.app_port
  image_digest       = var.image_digest
  jwt_key_version    = var.jwt_key_version
  kms_key_arns       = module.kms.key_arns
  subnet_ids         = module.network.subnet_ids["app"]
  security_group_ids = [module.network.security_group_ids["app"]]
  target_group_arn   = module.edge.target_group_arn
  db_address         = module.database.address
  db_resource_id     = module.database.resource_id
  db_secret_arn      = module.database.master_secret_arn
  redis_secret_arn   = module.cache.url_secret_arn
  jwt_issuer         = "https://${var.domain_name}"
  jwt_audience       = "fleetsec-api"
  log_retention_days = var.log_retention_days
  desired_count      = var.api_desired_count
  trusted_proxy_hops = var.enable_cloudfront ? 2 : 1
  ephemeral          = var.ephemeral_environment
}

module "logging" {
  source = "./modules/logging"

  name_prefix        = local.name_prefix
  account_id         = var.account_id
  trail_name         = local.trail_name
  evidence_bucket_id = module.storage.bucket_ids["evidence"]
  data_bucket_arn    = module.storage.bucket_arns["data"]
  kms_key_arns       = module.kms.key_arns
  log_retention_days = var.log_retention_days
  alert_emails       = var.alert_emails
  multi_region       = var.trail_multi_region
}

module "config" {
  source = "./modules/config"

  name_prefix             = local.name_prefix
  region                  = var.region
  regions                 = var.security_regions
  bucket_id               = module.storage.bucket_ids["config"]
  kms_key_arn             = module.kms.key_arns["logs"]
  service_linked_role_arn = var.create_config_service_linked_role ? null : "arn:${var.partition}:iam::${var.account_id}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"
  excluded_rules          = var.enable_guardduty ? [] : ["guardduty-enabled-centralized"]
}

module "detection" {
  source = "./modules/detection"

  name_prefix          = local.name_prefix
  account_id           = var.account_id
  partition            = var.partition
  region               = var.region
  regions              = var.security_regions
  artifacts_bucket_id  = module.storage.bucket_ids["config"]
  threat_intel_content = var.threat_intel_content
  alerts_topic_arn     = module.logging.alerts_topic_arn
  enable_guardduty     = var.enable_guardduty
  enable_security_hub  = var.enable_security_hub
}
