# Red, identidades y cómputo.

mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/mock" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:123456789012:log-group:mock" }
  }
  mock_resource "aws_ecr_repository" {
    defaults = {
      arn            = "arn:aws:ecr:us-east-1:123456789012:repository/mock"
      repository_url = "123456789012.dkr.ecr.us-east-1.amazonaws.com/mock"
    }
  }
  mock_resource "aws_secretsmanager_secret" {
    defaults = { arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:mock" }
  }
  mock_resource "aws_ecs_task_definition" {
    defaults = { arn = "arn:aws:ecs:us-east-1:123456789012:task-definition/mock:1" }
  }
}

variables {
  name_prefix        = "fleetsec-test"
  account_id         = "123456789012"
  partition          = "aws"
  region             = "us-east-1"
  app_port           = 8000
  log_retention_days = 365
}

run "network" {
  module {
    source = "../../modules/security-baseline/modules/network"
  }

  variables {
    vpc_cidr                  = "10.0.0.0/16"
    availability_zones        = ["us-east-1a", "us-east-1b"]
    cloudfront_prefix_list_id = "pl-00000000000000000"
    flow_logs_bucket_arn      = "arn:aws:s3:::mock"
    logs_kms_key_arn          = "arn:aws:kms:us-east-1:123456789012:key/logs"
  }

  assert {
    condition     = length(aws_subnet.public) >= 2 && length(aws_subnet.app) >= 2 && length(aws_subnet.data) >= 2
    error_message = "Se requieren tres capas en al menos dos zonas."
  }
  assert {
    condition = alltrue([
      for r in [
        aws_vpc_security_group_ingress_rule.alb_from_cloudfront,
        aws_vpc_security_group_ingress_rule.app_from_alb,
        aws_vpc_security_group_ingress_rule.data_from_app,
        aws_vpc_security_group_ingress_rule.endpoints_from_app,
        aws_vpc_security_group_ingress_rule.cache_from_app,
        aws_vpc_security_group_ingress_rule.cache_replication_in,
        aws_vpc_security_group_egress_rule.alb_to_app,
        aws_vpc_security_group_egress_rule.app_to_data,
        aws_vpc_security_group_egress_rule.app_to_endpoints,
        aws_vpc_security_group_egress_rule.app_to_cache,
        aws_vpc_security_group_egress_rule.cache_replication_out,
        aws_vpc_security_group_egress_rule.app_to_s3,
      ] : r.cidr_ipv4 == null && r.cidr_ipv6 == null
    ])
    error_message = "Una regla de SG usa CIDR. Solo se admiten referencias a SG o prefix lists."
  }
  assert {
    condition     = length(aws_route_table.app.route) == 0 && length(aws_route_table.data.route) == 0
    error_message = "Las capas app y data no deben tener rutas propias de salida."
  }
  assert {
    condition = alltrue(concat(
      [
        for r in concat(values(aws_network_acl_rule.data_in_postgres), values(aws_network_acl_rule.data_in_cache)) :
        contains([5432, 6379], r.from_port) && r.from_port == r.to_port && contains([for s in aws_subnet.app : s.cidr_block], r.cidr_block)
      ],
      [for r in aws_network_acl_rule.data_replication : contains([for s in aws_subnet.data : s.cidr_block], r.cidr_block)],
    ))
    error_message = "La NACL de datos admite algo más que PostgreSQL y Valkey desde app."
  }
  assert {
    condition = alltrue([
      for port in ["22", "3389"] :
      aws_network_acl_rule.front_deny_admin[port].rule_action == "deny" &&
      aws_network_acl_rule.front_deny_admin[port].from_port == tonumber(port) &&
      aws_network_acl_rule.front_deny_admin[port].rule_number < min([for r in aws_network_acl_rule.front_in : r.rule_number]...)
    ])
    error_message = "Las NACL de public y app no niegan 22 y 3389."
  }
  assert {
    condition     = aws_flow_log.s3.log_destination_type == "s3" && aws_flow_log.cloudwatch.log_destination_type == "cloud-watch-logs" && aws_flow_log.s3.traffic_type == "ALL"
    error_message = "Flow Logs debe ir a S3 y a CloudWatch."
  }
}

run "iam" {
  module {
    source = "../../modules/security-baseline/modules/iam"
  }

  variables {
    regions                  = ["us-east-1", "eu-west-1"]
    create_scp               = true
    scp_target_ids           = ["ou-examplerootid111-exampleouid111", "210987654321"]
    security_admin_role_arns = ["arn:aws:iam::123456789012:role/admin"]
  }

  assert {
    condition = (
      aws_iam_account_password_policy.this.minimum_password_length == 14 &&
      aws_iam_account_password_policy.this.max_password_age == 90 &&
      aws_iam_account_password_policy.this.password_reuse_prevention == 24
    )
    error_message = "Política de contraseñas distinta de 14/90/24."
  }
  assert {
    condition     = alltrue([for m in aws_ec2_instance_metadata_defaults.this : m.http_tokens == "required"])
    error_message = "IMDSv2 no es obligatorio en todas las regiones."
  }
  assert {
    condition = length(setsubtract(
      ["cloudtrail:DeleteTrail", "cloudtrail:StopLogging", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors"],
      flatten([for s in jsondecode(aws_organizations_policy.guardrails[0].content).Statement : s.Action if s.Effect == "Deny"])
    )) == 0
    error_message = "La SCP no cubre todas las acciones contra CloudTrail."
  }
  assert {
    # Lista completa y exacta: es la que publica infra/README.md.
    condition = toset(flatten([
      for s in jsondecode(aws_organizations_policy.guardrails[0].content).Statement : s.Action if startswith(s.Sid, "Protect")
      ])) == toset([
      "cloudtrail:DeleteTrail", "cloudtrail:StopLogging", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors",
      "config:DeleteConfigurationRecorder", "config:DeleteDeliveryChannel", "config:StopConfigurationRecorder",
      "config:PutConfigurationRecorder", "config:PutDeliveryChannel",
      "guardduty:DeleteDetector", "guardduty:UpdateDetector",
      "guardduty:DisassociateFromAdministratorAccount", "guardduty:DisassociateFromMasterAccount",
      "securityhub:DisableSecurityHub", "ec2:DeleteFlowLogs",
      "kms:DisableKey", "kms:DisableKeyRotation", "kms:ScheduleKeyDeletion",
      "organizations:LeaveOrganization",
      "logs:DeleteLogGroup", "logs:DeleteLogStream", "logs:DeleteMetricFilter", "logs:PutRetentionPolicy",
      "events:DeleteRule", "events:DisableRule", "events:RemoveTargets",
      "cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions",
      "sns:DeleteTopic", "sns:Unsubscribe",
    ])
    error_message = "La lista de acciones antiforenses de la SCP no es la documentada."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_organizations_policy.guardrails[0].content).Statement :
      try(tolist(s.Condition.ArnNotLike["aws:PrincipalArn"]) == tolist(var.security_admin_role_arns), false) if startswith(s.Sid, "Protect")
    ])
    error_message = "La SCP no exime al rol de seguridad."
  }
  assert {
    # Fuera de los recursos del módulo, cada equipo gestiona sus registros y alarmas.
    condition = alltrue(flatten([
      for s in jsondecode(aws_organizations_policy.guardrails[0].content).Statement : [
        for r in s.Resource : strcontains(r, var.name_prefix)
      ] if s.Sid == "ProtectSecurityLogsAndAlerts"
    ]))
    error_message = "La SCP bloquea registros o alarmas ajenos al módulo."
  }
  assert {
    # Las usa el playbook de ir/ con un rol que no está exento.
    condition = length(setintersection(
      ["kms:PutKeyPolicy", "iam:AttachUserPolicy", "iam:PutUserPolicy", "s3:PutBucketPolicy", "ec2:CreateSnapshots"],
      flatten([for s in jsondecode(aws_organizations_policy.guardrails[0].content).Statement : s.Action if startswith(s.Sid, "Protect")])
    )) == 0
    error_message = "La SCP bloquea la contención del incidente."
  }
  assert {
    condition     = length(aws_organizations_policy.guardrails[0].content) <= 10240
    error_message = "La SCP supera los 10.240 caracteres que admite AWS Organizations."
  }
  assert {
    condition     = toset([for a in aws_organizations_policy_attachment.guardrails : a.target_id]) == toset(var.scp_target_ids)
    error_message = "La SCP no se adjunta a todos sus destinos."
  }
}

run "compute" {
  module {
    source = "../../modules/security-baseline/modules/compute"
  }

  variables {
    image_digest       = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    jwt_key_version    = 1
    subnet_ids         = ["subnet-a", "subnet-b"]
    security_group_ids = ["sg-app"]
    target_group_arn   = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/mock/0000000000000000"
    db_address         = "db.example"
    db_resource_id     = "db-MOCK"
    db_secret_arn      = "arn:aws:secretsmanager:us-east-1:123456789012:secret:rds!db-mock"
    redis_secret_arn   = "arn:aws:secretsmanager:us-east-1:123456789012:secret:redis"
    jwt_issuer         = "https://api.example"
    jwt_audience       = "api"
    kms_key_arns = {
      rds     = "arn:aws:kms:us-east-1:123456789012:key/rds"
      s3      = "arn:aws:kms:us-east-1:123456789012:key/s3"
      ecs     = "arn:aws:kms:us-east-1:123456789012:key/ecs"
      secrets = "arn:aws:kms:us-east-1:123456789012:key/secrets"
      logs    = "arn:aws:kms:us-east-1:123456789012:key/logs"
      events  = "arn:aws:kms:us-east-1:123456789012:key/events"
    }
  }

  assert {
    condition = alltrue(flatten([
      for p in concat(values(aws_iam_role_policy.task), values(aws_iam_role_policy.execution)) : [
        for s in jsondecode(p.policy).Statement : [for a in s.Action : !strcontains(a, "*")]
      ]
    ]))
    error_message = "Un rol ECS usa comodines en Action."
  }
  assert {
    condition = alltrue(flatten([
      for p in concat(values(aws_iam_role_policy.task), values(aws_iam_role_policy.execution)) : [
        for s in jsondecode(p.policy).Statement : !contains(s.Resource, "*") || s.Action == ["ecr:GetAuthorizationToken"]
      ]
    ]))
    error_message = "Un rol ECS usa Resource * fuera de ecr:GetAuthorizationToken."
  }
  assert {
    condition = (
      !strcontains(aws_iam_role_policy.execution["api"].policy, var.db_secret_arn) &&
      strcontains(aws_iam_role_policy.execution["migrator"].policy, var.db_secret_arn) &&
      alltrue([for p in aws_iam_role_policy.task : !strcontains(p.policy, var.db_secret_arn)])
    )
    error_message = "Solo migrator debe recibir la credencial maestra."
  }
  assert {
    condition = alltrue(flatten([
      for p in aws_iam_role_policy.task : [
        for s in jsondecode(p.policy).Statement : [
          for r in s.Resource : endswith(r, ":dbuser:${var.db_resource_id}/fleetsec_app")
        ] if contains(s.Action, "rds-db:connect")
      ]
    ])) && keys(aws_iam_role_policy.task) == ["api"]
    error_message = "rds-db:connect debe limitarse a fleetsec_app y solo para api."
  }
  assert {
    # Variables sin valor por defecto en app/fleetsec/config.py, más DB_AUTH=iam.
    condition = length(setsubtract(
      [
        "DB_AUTH", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "AWS_REGION",
        "JWT_ISSUER", "JWT_AUDIENCE", "DOCUMENTS_DIR", "JWT_SIGNING_KEY", "REDIS_URL",
      ],
      concat(
        [for e in jsondecode(aws_ecs_task_definition.this["api"].container_definitions)[0].environment : e.name],
        [for e in jsondecode(aws_ecs_task_definition.this["api"].container_definitions)[0].secrets : e.name],
      )
    )) == 0
    error_message = "A la tarea api le falta una variable obligatoria."
  }
  assert {
    condition = (
      length(setintersection(
        ["JWT_SIGNING_KEY", "REDIS_URL", "DB_MASTER_SECRET"],
        flatten([for t in aws_ecs_task_definition.this : [for e in jsondecode(t.container_definitions)[0].environment : e.name]])
      )) == 0
    )
    error_message = "Un secreto viaja como variable en claro."
  }
  assert {
    condition = (
      jsondecode(aws_ecs_task_definition.this["migrator"].container_definitions)[0].command == ["python", "-m", "fleetsec.migrate"] &&
      strcontains(jsonencode(jsondecode(aws_ecs_task_definition.this["api"].container_definitions)[0].healthCheck.command), "/health")
    )
    error_message = "Comando de migrator o health check de api distintos del contrato."
  }
  assert {
    condition = alltrue(flatten([
      for t in aws_ecs_task_definition.this : [
        for c in jsondecode(t.container_definitions) :
        c.readonlyRootFilesystem && !c.privileged && strcontains(c.image, "@sha256:")
      ]
    ]))
    error_message = "Contenedor con escritura en raíz, privilegiado o sin digest."
  }
}
