resource "aws_lb" "this" {
  #checkov:skip=CKV2_AWS_76:Falso positivo por bloque dynamic - KnownBadInputs en BLOCK verificado sobre el plan en scripts/check_plan.py (2026-12-28, PublicAlex)
  name                       = "${var.name}-alb"
  load_balancer_type         = "application"
  internal                   = false
  subnets                    = local.subnet_ids["public"]
  security_groups            = [aws_security_group.this["alb"].id]
  drop_invalid_header_fields = true
  enable_deletion_protection = true

  access_logs {
    bucket  = aws_s3_bucket.this["access"].id
    prefix  = "alb"
    enabled = true
  }
  depends_on = [aws_s3_bucket_policy.this]
}

resource "aws_lb_target_group" "app" {
  #checkov:skip=CKV_AWS_378:TLS termina en el ALB; el tramo interno va por subred privada (2026-12-28, PublicAlex)
  name        = "${var.name}-app"
  port        = var.app_port
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = aws_vpc.this.id
  health_check {
    path    = "/health"
    matcher = "200"
  }
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.this.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.certificate_arn
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

resource "aws_cloudfront_distribution" "this" {
  #checkov:skip=CKV2_AWS_47:Falso positivo por bloque dynamic - KnownBadInputs en BLOCK verificado sobre el plan en scripts/check_plan.py (2026-12-28, PublicAlex)
  #checkov:skip=CKV_AWS_86:El detalle de peticiones queda en los logs del WAF y del ALB (2026-12-28, PublicAlex)
  #checkov:skip=CKV2_AWS_32:Usa la politica gestionada SecurityHeadersPolicy por ID; verificado sobre el plan en scripts/check_plan.py (2026-12-28, PublicAlex)
  #checkov:skip=CKV_AWS_310:Un solo origen, ya redundante en 2 AZ (2026-12-28, PublicAlex)
  #checkov:skip=CKV_AWS_305:Es una API; no hay documento raiz (2026-12-28, PublicAlex)
  #checkov:skip=CKV_AWS_374:La geo-restriccion se hace en WAF porque necesita excepciones por IP (2026-12-28, PublicAlex)
  enabled         = true
  is_ipv6_enabled = true
  aliases         = [var.api_domain]
  web_acl_id      = aws_wafv2_web_acl.this["cloudfront"].arn

  origin {
    origin_id   = "alb"
    domain_name = var.origin_domain
    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }

  # IDs de politicas gestionadas por AWS: CachingDisabled, AllViewerExceptHostHeader y SecurityHeadersPolicy.
  default_cache_behavior {
    target_origin_id           = "alb"
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods             = ["GET", "HEAD"]
    cache_policy_id            = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
    origin_request_policy_id   = "b689b0a8-53d0-40ab-baf2-68738e2966ac"
    response_headers_policy_id = "67f7725c-6f97-4210-82d7-5512b31e9d03"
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
