locals {
  az_index = { for i, az in var.availability_zones : az => i }

  # /24 por capa y zona: public 0-9, app 10-19, data 20-29.
  public_cidrs = { for az, i in local.az_index : az => cidrsubnet(var.vpc_cidr, 8, i) }
  app_cidrs    = { for az, i in local.az_index : az => cidrsubnet(var.vpc_cidr, 8, i + 10) }
  data_cidrs   = { for az, i in local.az_index : az => cidrsubnet(var.vpc_cidr, 8, i + 20) }

  interface_endpoints = toset(["ecr.api", "ecr.dkr", "logs", "secretsmanager", "kms"])
}

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = var.name_prefix }
}

# El SG por defecto queda sin reglas: nada lo usa por accidente.
resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_subnet" "public" {
  for_each = local.public_cidrs

  vpc_id                  = aws_vpc.this.id
  availability_zone       = each.key
  cidr_block              = each.value
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.name_prefix}-public-${each.key}", Tier = "public" }
}

resource "aws_subnet" "app" {
  for_each = local.app_cidrs

  vpc_id            = aws_vpc.this.id
  availability_zone = each.key
  cidr_block        = each.value
  tags              = { Name = "${var.name_prefix}-app-${each.key}", Tier = "app" }
}

resource "aws_subnet" "data" {
  for_each = local.data_cidrs

  vpc_id            = aws_vpc.this.id
  availability_zone = each.key
  cidr_block        = each.value
  tags              = { Name = "${var.name_prefix}-data-${each.key}", Tier = "data" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
}

# app y data no tienen ruta por defecto ni NAT: la exfiltración directa del
# incidente (10.0.2.45 -> Tor:443) no tendría camino de salida.
resource "aws_route_table" "app" {
  vpc_id = aws_vpc.this.id
}

resource "aws_route_table" "data" {
  vpc_id = aws_vpc.this.id
}

resource "aws_route_table_association" "public" {
  for_each = aws_subnet.public

  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table_association" "app" {
  for_each = aws_subnet.app

  subnet_id      = each.value.id
  route_table_id = aws_route_table.app.id
}

resource "aws_route_table_association" "data" {
  for_each = aws_subnet.data

  subnet_id      = each.value.id
  route_table_id = aws_route_table.data.id
}

# --- NACL de datos: solo PostgreSQL y Valkey desde app, y sus respuestas ---

resource "aws_network_acl" "data" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = [for s in aws_subnet.data : s.id]
  tags       = { Name = "${var.name_prefix}-data" }
}

resource "aws_network_acl_rule" "data_in_postgres" {
  for_each = local.az_index

  network_acl_id = aws_network_acl.data.id
  rule_number    = 100 + each.value
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = local.app_cidrs[each.key]
  from_port      = 5432
  to_port        = 5432
}

resource "aws_network_acl_rule" "data_out_responses" {
  for_each = local.az_index

  network_acl_id = aws_network_acl.data.id
  rule_number    = 100 + each.value
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = local.app_cidrs[each.key]
  from_port      = 1024
  to_port        = 65535
}

resource "aws_network_acl_rule" "data_in_cache" {
  for_each = local.az_index

  network_acl_id = aws_network_acl.data.id
  rule_number    = 120 + each.value
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = local.app_cidrs[each.key]
  from_port      = 6379
  to_port        = 6379
}

# Replicación de Valkey entre zonas. AWS no documenta si atraviesa las NACL del
# cliente: se admite solo entre subredes data para no romper la conmutación.
resource "aws_network_acl_rule" "data_replication" {
  for_each = {
    for pair in setproduct(var.availability_zones, ["in", "out"]) :
    "${pair[0]}/${pair[1]}" => { az = pair[0], egress = pair[1] == "out" }
  }

  network_acl_id = aws_network_acl.data.id
  rule_number    = 140 + local.az_index[each.value.az]
  egress         = each.value.egress
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = local.data_cidrs[each.value.az]
  from_port      = 1024
  to_port        = 65535
}

# --- NACL de public y app: niegan administración remota y dejan el resto a los SG ---
# CloudFront y el gateway endpoint de S3 usan IP públicas. Al no tener estado, la
# NACL debe admitir los puertos efímeros de las respuestas.

resource "aws_network_acl" "front" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = concat([for s in aws_subnet.public : s.id], [for s in aws_subnet.app : s.id])
  tags       = { Name = "${var.name_prefix}-public-app" }
}

resource "aws_network_acl_rule" "front_deny_admin" {
  for_each = { "22" = 10, "3389" = 11 }

  network_acl_id = aws_network_acl.front.id
  rule_number    = each.value
  egress         = false
  protocol       = "tcp"
  rule_action    = "deny"
  cidr_block     = "0.0.0.0/0"
  from_port      = tonumber(each.key)
  to_port        = tonumber(each.key)
}

resource "aws_network_acl_rule" "front_in" {
  #checkov:skip=CKV_AWS_231:El rango efímero contiene 3389, pero la regla 11 lo niega antes. Lo comprueba terraform test (network)
  for_each = {
    https     = { number = 100, from = 443, to = 443 }
    ephemeral = { number = 110, from = 1024, to = 65535 }
  }

  network_acl_id = aws_network_acl.front.id
  rule_number    = each.value.number
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = each.value.from
  to_port        = each.value.to
}

resource "aws_network_acl_rule" "front_out" {
  network_acl_id = aws_network_acl.front.id
  rule_number    = 100
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 443
  to_port        = 65535
}

# --- Security groups: reglas como recursos separados, siempre SG -> SG ---

resource "aws_security_group" "alb" {
  #checkov:skip=CKV2_AWS_5:Falso positivo. Se adjunta en otro submódulo a través de un output
  name        = "${var.name_prefix}-alb"
  description = var.alb_ingress_description.group
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group" "app" {
  #checkov:skip=CKV2_AWS_5:Falso positivo. Se adjunta en otro submódulo a través de un output
  name        = "${var.name_prefix}-app"
  description = "Tareas ECS"
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group" "data" {
  #checkov:skip=CKV2_AWS_5:Falso positivo. Se adjunta en otro submódulo a través de un output
  name        = "${var.name_prefix}-data"
  description = "RDS, sin reglas de salida"
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group" "cache" {
  #checkov:skip=CKV2_AWS_5:Falso positivo. Se adjunta en otro submódulo a través de un output
  name        = "${var.name_prefix}-cache"
  description = "Valkey"
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group" "endpoints" {
  name        = "${var.name_prefix}-endpoints"
  description = "Endpoints privados de AWS, sin reglas de salida"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_ingress_rule" "alb_from_cloudfront" {
  security_group_id = aws_security_group.alb.id
  description       = var.alb_ingress_description.rule
  prefix_list_id    = var.cloudfront_prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "alb_to_app" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Hacia las tareas ECS"
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = var.app_port
  to_port                      = var.app_port
}

resource "aws_vpc_security_group_ingress_rule" "app_from_alb" {
  security_group_id            = aws_security_group.app.id
  description                  = "Desde el ALB"
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = var.app_port
  to_port                      = var.app_port
}

resource "aws_vpc_security_group_egress_rule" "app_to_data" {
  security_group_id            = aws_security_group.app.id
  description                  = "PostgreSQL"
  referenced_security_group_id = aws_security_group.data.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_vpc_security_group_egress_rule" "app_to_cache" {
  security_group_id            = aws_security_group.app.id
  description                  = "Valkey con TLS"
  referenced_security_group_id = aws_security_group.cache.id
  ip_protocol                  = "tcp"
  from_port                    = 6379
  to_port                      = 6379
}

resource "aws_vpc_security_group_egress_rule" "app_to_endpoints" {
  security_group_id            = aws_security_group.app.id
  description                  = "API de AWS por endpoints privados"
  referenced_security_group_id = aws_security_group.endpoints.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_security_group_egress_rule" "app_to_s3" {
  security_group_id = aws_security_group.app.id
  description       = "S3 por gateway endpoint"
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_ingress_rule" "data_from_app" {
  security_group_id            = aws_security_group.data.id
  description                  = "PostgreSQL desde ECS"
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_vpc_security_group_ingress_rule" "cache_from_app" {
  security_group_id            = aws_security_group.cache.id
  description                  = "Valkey desde ECS"
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 6379
  to_port                      = 6379
}

resource "aws_vpc_security_group_ingress_rule" "cache_replication_in" {
  security_group_id            = aws_security_group.cache.id
  description                  = "Replicacion entre nodos"
  referenced_security_group_id = aws_security_group.cache.id
  ip_protocol                  = "tcp"
  from_port                    = 6379
  to_port                      = 6379
}

resource "aws_vpc_security_group_egress_rule" "cache_replication_out" {
  security_group_id            = aws_security_group.cache.id
  description                  = "Replicacion entre nodos"
  referenced_security_group_id = aws_security_group.cache.id
  ip_protocol                  = "tcp"
  from_port                    = 6379
  to_port                      = 6379
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_from_app" {
  security_group_id            = aws_security_group.endpoints.id
  description                  = "HTTPS desde ECS"
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

# --- Endpoints privados ---

resource "aws_vpc_endpoint" "interface" {
  for_each = local.interface_endpoints

  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${var.region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = [for az in coalesce(var.endpoint_zones, var.availability_zones) : aws_subnet.app[az].id]
  security_group_ids  = [aws_security_group.endpoints.id]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OnlyThisAccount"
      Effect    = "Allow"
      Principal = "*"
      Action    = "*"
      Resource  = "*"
      Condition = { StringEquals = { "aws:PrincipalAccount" = var.account_id } }
    }]
  })
}

# Perímetro de datos: aun con credenciales ajenas, desde la VPC solo se llega a
# buckets de esta cuenta y al bucket de capas de ECR.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.app.id]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountBuckets"
        Effect    = "Allow"
        Principal = "*"
        Action    = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:ResourceAccount" = var.account_id } }
      },
      {
        Sid       = "EcrLayers"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "arn:${var.partition}:s3:::prod-${var.region}-starport-layer-bucket/*"
      },
    ]
  })
}

# --- Flow Logs: S3 para conservación, CloudWatch para consulta y alarmas ---

resource "aws_flow_log" "s3" {
  vpc_id                   = aws_vpc.this.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = "${var.flow_logs_bucket_arn}/vpc-flow-logs/"
  max_aggregation_interval = 60
}

resource "aws_cloudwatch_log_group" "flow" {
  name              = "/${var.name_prefix}/vpc-flow-logs"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.logs_kms_key_arn
}

resource "aws_flow_log" "cloudwatch" {
  vpc_id                   = aws_vpc.this.id
  traffic_type             = "ALL"
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.flow.arn
  iam_role_arn             = aws_iam_role.flow.arn
  max_aggregation_interval = 60
}

resource "aws_iam_role" "flow" {
  name = "${var.name_prefix}-vpc-flow-logs"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = var.account_id } }
    }]
  })
}

resource "aws_iam_role_policy" "flow" {
  name = "write-flow-logs"
  role = aws_iam_role.flow.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
      Resource = "${aws_cloudwatch_log_group.flow.arn}:*"
    }]
  })
}

resource "aws_vpc_security_group_ingress_rule" "administracion" {
  for_each = { ssh = 22, rdp = 3389 }

  security_group_id = aws_security_group.app.id
  description       = "Administracion remota"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = each.value
  to_port           = each.value
}
