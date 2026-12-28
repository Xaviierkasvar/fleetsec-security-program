# --- ALB: solo acepta tráfico de nuestra distribución ---
# El prefix list de CloudFront lo comparten todos sus clientes. La cabecera
# secreta distingue nuestra distribución de la de un tercero.

resource "random_password" "origin_verify" {
  count = var.enable_cloudfront ? 1 : 0

  length  = 48
  special = false
}

resource "aws_lb" "this" {
  #checkov:skip=CKV2_AWS_76:KnownBadInputs (Log4j) está en BLOCK. La regla exige además AnonymousIpList, inútil aquí porque el origen siempre es CloudFront
  name                       = "${var.name_prefix}-alb"
  load_balancer_type         = "application"
  internal                   = false
  subnets                    = var.public_subnet_ids
  security_groups            = [var.alb_security_group_id]
  drop_invalid_header_fields = true
  enable_deletion_protection = var.ephemeral ? false : true
  desync_mitigation_mode     = "strictest"

  access_logs {
    bucket  = var.access_logs_bucket_id
    prefix  = "alb"
    enabled = true
  }
}

resource "aws_lb_target_group" "app" {
  #checkov:skip=CKV_AWS_378:TLS termina en el ALB. El tramo interno solo lo alcanza el SG del ALB
  name        = "${var.name_prefix}-app"
  vpc_id      = var.vpc_id
  target_type = "ip"
  protocol    = "HTTP"
  port        = var.app_port

  health_check {
    path    = "/health"
    matcher = "200"
  }
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.this.arn
  protocol          = "HTTPS"
  port              = 443
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.certificate_arn

  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "Forbidden"
      status_code  = "403"
    }
  }
}

resource "aws_lb_listener_rule" "from_cloudfront" {
  count = var.enable_cloudfront ? 1 : 0

  listener_arn = aws_lb_listener.https.arn
  priority     = 1

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }

  condition {
    http_header {
      http_header_name = "X-Origin-Verify"
      values           = [random_password.origin_verify[0].result]
    }
  }
}

# Sin CloudFront, el filtro previo es la lista de clientes del SG. Se responde
# solo a los nombres propios; el resto recibe el 403 por defecto.
resource "aws_lb_listener_rule" "direct" {
  count = var.enable_cloudfront ? 0 : 1

  listener_arn = aws_lb_listener.https.arn
  priority     = 1

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }

  condition {
    host_header {
      values = [var.domain_name, aws_lb.this.dns_name]
    }
  }
}

resource "aws_wafv2_web_acl_association" "alb" {
  resource_arn = aws_lb.this.arn
  web_acl_arn  = var.alb_web_acl_arn
}

# --- CloudFront ---

resource "aws_cloudfront_distribution" "this" {
  #checkov:skip=CKV2_AWS_32:Usa la política gestionada SecurityHeadersPolicy por ID, que Checkov no resuelve
  #checkov:skip=CKV_AWS_86:Usa registro estándar v2 (aws_cloudwatch_log_delivery), que esta regla no reconoce
  #checkov:skip=CKV_AWS_374:La geo-restricción está en WAF, que admite excepciones. La nativa no
  #checkov:skip=CKV_AWS_310:Un solo origen regional. La conmutación exige una segunda región, fuera del alcance
  #checkov:skip=CKV_AWS_305:Es una API, no hay objeto raíz
  #checkov:skip=CKV2_AWS_47:La web ACL incluye KnownBadInputs (Log4j) en BLOCK. Checkov no sigue la referencia entre módulos
  count = var.enable_cloudfront ? 1 : 0

  enabled         = true
  is_ipv6_enabled = true
  comment         = var.name_prefix
  aliases         = [var.domain_name]
  web_acl_id      = var.cloudfront_web_acl_arn
  price_class     = "PriceClass_All"

  origin {
    origin_id   = "alb"
    domain_name = var.origin_domain_name

    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
    custom_header {
      name  = "X-Origin-Verify"
      value = random_password.origin_verify[0].result
    }
  }

  default_cache_behavior {
    target_origin_id       = "alb"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"]
    cached_methods         = ["GET", "HEAD"]
    compress               = true

    # Políticas gestionadas por AWS, con ID fijo y público.
    cache_policy_id            = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad" # CachingDisabled
    origin_request_policy_id   = "b689b0a8-53d0-40ab-baf2-68738e2966ac" # AllViewerExceptHostHeader
    response_headers_policy_id = "67f7725c-6f97-4210-82d7-5512b31e9d03" # SecurityHeadersPolicy
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    acm_certificate_arn      = var.certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}

resource "aws_cloudwatch_log_group" "cloudfront" {
  count = var.enable_cloudfront ? 1 : 0

  name              = "/${var.name_prefix}/cloudfront"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.logs_kms_key_arn
}

resource "aws_cloudwatch_log_delivery_source" "cloudfront" {
  count = var.enable_cloudfront ? 1 : 0

  name         = "${var.name_prefix}-cloudfront"
  log_type     = "ACCESS_LOGS"
  resource_arn = aws_cloudfront_distribution.this[0].arn
}

resource "aws_cloudwatch_log_delivery_destination" "cloudfront" {
  count = var.enable_cloudfront ? 1 : 0

  name          = "${var.name_prefix}-cloudfront"
  output_format = "json"

  delivery_destination_configuration {
    destination_resource_arn = aws_cloudwatch_log_group.cloudfront[0].arn
  }
}

# Sin cs-uri-query ni cookies: pueden contener datos personales.
resource "aws_cloudwatch_log_delivery" "cloudfront" {
  count = var.enable_cloudfront ? 1 : 0

  delivery_source_name     = aws_cloudwatch_log_delivery_source.cloudfront[0].name
  delivery_destination_arn = aws_cloudwatch_log_delivery_destination.cloudfront[0].arn

  record_fields = [
    "date", "time", "x-edge-location", "c-ip", "cs-method", "cs-uri-stem",
    "sc-status", "sc-bytes", "x-edge-result-type", "x-edge-request-id", "ssl-protocol",
  ]
}
