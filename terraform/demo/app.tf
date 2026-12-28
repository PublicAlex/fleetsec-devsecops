# Fase 2: solo se crea cuando hay una imagen que desplegar.
locals {
  app      = var.app_image_tar != null
  n        = local.app ? 1 : 0
  app_port = 8000
}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

data "aws_ec2_managed_prefix_list" "cloudfront" {
  name = "com.amazonaws.global.cloudfront.origin-facing"
}

resource "aws_vpc" "this" {
  count = local.n

  #checkov:skip=CKV2_AWS_11:Demo temporal; los Flow Logs estan en el modulo de produccion (2026-12-28, PublicAlex)
  cidr_block           = "10.20.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = local.name }
}

resource "aws_default_security_group" "this" {
  count  = local.n
  vpc_id = aws_vpc.this[0].id
}

# CloudFront VPC origins exige un IGW asociado a la VPC, pero ninguna ruta apunta a el.
resource "aws_internet_gateway" "this" {
  count  = local.n
  vpc_id = aws_vpc.this[0].id
}

resource "aws_subnet" "app" {
  count = local.n

  vpc_id                  = aws_vpc.this[0].id
  cidr_block              = "10.20.10.0/24"
  availability_zone       = "${local.region}a"
  map_public_ip_on_launch = false
  tags                    = { Name = "${local.name}-app" }
}

resource "aws_route_table" "app" {
  count  = local.n
  vpc_id = aws_vpc.this[0].id
}

resource "aws_route_table_association" "app" {
  count          = local.n
  subnet_id      = aws_subnet.app[0].id
  route_table_id = aws_route_table.app[0].id
}

# Gratis. Tambien da acceso a los repositorios dnf de Amazon Linux, alojados en S3.
resource "aws_vpc_endpoint" "s3" {
  count = local.n

  vpc_id            = aws_vpc.this[0].id
  service_name      = "com.amazonaws.${local.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.app[0].id]
}

resource "aws_vpc_endpoint" "interface" {
  for_each = local.app ? toset(["logs", "secretsmanager"]) : toset([])

  vpc_id              = aws_vpc.this[0].id
  service_name        = "com.amazonaws.${local.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = [aws_subnet.app[0].id]
  security_group_ids  = [aws_security_group.this["endpoints"].id]
}

resource "aws_security_group" "this" {
  for_each = local.app ? { app = "Servidor de la API", endpoints = "VPC endpoints" } : {}

  #checkov:skip=CKV2_AWS_5:Falso positivo por for_each (2026-12-28, PublicAlex)
  name        = "${local.name}-${each.key}"
  description = each.value
  vpc_id      = aws_vpc.this[0].id
}

resource "aws_vpc_security_group_ingress_rule" "app" {
  count = local.n

  security_group_id = aws_security_group.this["app"].id
  description       = "API desde CloudFront"
  prefix_list_id    = data.aws_ec2_managed_prefix_list.cloudfront.id
  ip_protocol       = "tcp"
  from_port         = local.app_port
  to_port           = local.app_port
}

resource "aws_vpc_security_group_egress_rule" "app_s3" {
  count = local.n

  security_group_id = aws_security_group.this["app"].id
  description       = "S3 por gateway endpoint"
  prefix_list_id    = aws_vpc_endpoint.s3[0].prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "app_endpoints" {
  count = local.n

  security_group_id            = aws_security_group.this["app"].id
  referenced_security_group_id = aws_security_group.this["endpoints"].id
  description                  = "VPC endpoints"
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_security_group_ingress_rule" "endpoints" {
  count = local.n

  security_group_id            = aws_security_group.this["endpoints"].id
  referenced_security_group_id = aws_security_group.this["app"].id
  description                  = "HTTPS desde la API"
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

# --- Secreto y artefacto ---

# Efimero y write-only: el valor no queda en el state ni en el plan.
ephemeral "random_password" "jwt" {
  length  = 64
  special = false
}

resource "aws_secretsmanager_secret" "jwt" {
  count = local.n

  #checkov:skip=CKV2_AWS_57:Demo temporal; la rotacion se muestra en RDS dentro del modulo de produccion (2026-12-28, PublicAlex)
  name                    = "${local.name}/jwt"
  kms_key_id              = aws_kms_key.this["data"].arn
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "jwt" {
  count = local.n

  secret_id                = aws_secretsmanager_secret.jwt[0].id
  secret_string_wo         = ephemeral.random_password.jwt.result
  secret_string_wo_version = 1
}

resource "aws_s3_object" "image" {
  count = local.n

  bucket      = aws_s3_bucket.this["data"].id
  key         = "releases/${filesha256(var.app_image_tar)}.tar.gz"
  source      = var.app_image_tar
  source_hash = filesha256(var.app_image_tar)
  depends_on  = [aws_s3_bucket_server_side_encryption_configuration.this]
}

# Version activa. Terraform solo pone la primera; despues la cambia el pipeline desde staging.
resource "aws_s3_object" "current" {
  count = local.n

  bucket  = aws_s3_bucket.this["data"].id
  key     = "releases/current"
  content = filesha256(var.app_image_tar)

  lifecycle {
    ignore_changes = [content]
  }
  depends_on = [aws_s3_object.image]
}

resource "aws_cloudwatch_log_group" "app" {
  count = local.n

  #checkov:skip=CKV_AWS_338:Demo temporal; el modulo de produccion retiene 365 dias (2026-12-28, PublicAlex)
  name              = "/${local.name}/app"
  retention_in_days = 7
  kms_key_id        = aws_kms_key.this["logs"].arn
}

# --- Servidor ---

resource "aws_iam_role" "app" {
  count = local.n

  name = "${local.name}-app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }]
  })
}

resource "aws_iam_role_policy" "app" {
  count = local.n

  name = "app"
  role = aws_iam_role.app[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "s3:GetObject", Resource = "${aws_s3_bucket.this["data"].arn}/releases/*" },
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.jwt[0].arn },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.app[0].arn}:*" },
      {
        Effect    = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.this["data"].arn
        Condition = { StringEquals = { "kms:ViaService" = ["s3.${local.region}.amazonaws.com", "secretsmanager.${local.region}.amazonaws.com"] } }
      },
    ]
  })
}

resource "aws_iam_instance_profile" "app" {
  count = local.n
  name  = "${local.name}-app"
  role  = aws_iam_role.app[0].name
}

resource "aws_instance" "app" {
  count = local.n

  #checkov:skip=CKV_AWS_126:Demo temporal; basta el monitoreo basico (2026-12-28, PublicAlex)
  ami                         = data.aws_ssm_parameter.al2023.insecure_value
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.app[0].id
  vpc_security_group_ids      = [aws_security_group.this["app"].id]
  iam_instance_profile        = aws_iam_instance_profile.app[0].name
  associate_public_ip_address = false
  ebs_optimized               = true
  user_data_replace_on_change = true

  # IMDSv2 con un solo salto: un SSRF en el contenedor no puede obtener las credenciales del rol.
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted   = true
    volume_type = "gp3"
    volume_size = 8
  }

  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    region    = local.region
    releases  = "s3://${aws_s3_bucket.this["data"].id}/releases"
    secret_id = aws_secretsmanager_secret.jwt[0].id
    log_group = aws_cloudwatch_log_group.app[0].name
    port      = local.app_port
  })

  lifecycle {
    ignore_changes = [ami]
  }

  tags = { Name = "${local.name}-app" }
  depends_on = [
    aws_secretsmanager_secret_version.jwt, aws_iam_role_policy.app, aws_vpc_endpoint.interface,
    aws_route_table_association.app, aws_vpc_security_group_egress_rule.app_s3,
    aws_vpc_security_group_egress_rule.app_endpoints, aws_vpc_security_group_ingress_rule.endpoints,
    aws_s3_object.current,
  ]
}

# --- Borde ---

resource "aws_cloudfront_vpc_origin" "app" {
  count = local.n

  vpc_origin_endpoint_config {
    name                   = "${local.name}-app"
    arn                    = aws_instance.app[0].arn
    http_port              = local.app_port
    https_port             = 443
    origin_protocol_policy = "http-only"
    origin_ssl_protocols {
      items    = ["TLSv1.2"]
      quantity = 1
    }
  }
  depends_on = [aws_internet_gateway.this]
}

resource "aws_cloudfront_distribution" "app" {
  count = local.n

  #checkov:skip=CKV_AWS_86:Los logs del WAF cubren la demo (2026-12-28, PublicAlex)
  #checkov:skip=CKV_AWS_174:Sin dominio propio se usa el certificado de cloudfront.net, que no permite fijar la version minima de TLS (2026-12-28, PublicAlex)
  #checkov:skip=CKV2_AWS_42:Demo sin dominio propio (2026-12-28, PublicAlex)
  #checkov:skip=CKV_AWS_305:Es una API; no hay documento raiz (2026-12-28, PublicAlex)
  #checkov:skip=CKV_AWS_310:Demo con un solo origen (2026-12-28, PublicAlex)
  #checkov:skip=CKV_AWS_374:La geo-restriccion se hace en WAF (2026-12-28, PublicAlex)
  #checkov:skip=CKV2_AWS_32:Usa la politica gestionada SecurityHeadersPolicy por ID (2026-12-28, PublicAlex)
  #checkov:skip=CKV2_AWS_47:Falso positivo por bloque dynamic; KnownBadInputs esta en BLOCK (2026-12-28, PublicAlex)
  enabled     = true
  price_class = "PriceClass_All"
  web_acl_id  = aws_wafv2_web_acl.app[0].arn

  origin {
    origin_id   = "app"
    domain_name = aws_instance.app[0].private_dns
    vpc_origin_config {
      vpc_origin_id = aws_cloudfront_vpc_origin.app[0].id
    }
  }

  default_cache_behavior {
    target_origin_id           = "app"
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
    cloudfront_default_certificate = true
  }
}

resource "aws_wafv2_web_acl" "app" {
  count = local.n

  #checkov:skip=CKV_AWS_192:Falso positivo por bloque dynamic; KnownBadInputs esta en BLOCK (2026-12-28, PublicAlex)
  name  = local.name
  scope = "CLOUDFRONT"

  default_action {
    allow {}
  }

  rule {
    name     = "geo-restriction"
    priority = 1
    action {
      block {}
    }
    statement {
      not_statement {
        statement {
          geo_match_statement {
            country_codes = var.allowed_countries
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "geo-restriction"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "auth-rate-limit"
    priority = 2
    action {
      block {
        custom_response {
          response_code = 429
        }
      }
    }
    statement {
      rate_based_statement {
        limit                 = 1000
        evaluation_window_sec = 300
        aggregate_key_type    = "IP"
        scope_down_statement {
          byte_match_statement {
            search_string         = "/auth/"
            positional_constraint = "STARTS_WITH"
            field_to_match {
              uri_path {}
            }
            text_transformation {
              priority = 0
              type     = "URL_DECODE"
            }
            text_transformation {
              priority = 1
              type     = "LOWERCASE"
            }
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "auth-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  dynamic "rule" {
    for_each = { AWSManagedRulesSQLiRuleSet = 10, AWSManagedRulesKnownBadInputsRuleSet = 20, AWSManagedRulesCommonRuleSet = 30 }
    content {
      name     = rule.key
      priority = rule.value
      override_action {
        none {}
      }
      statement {
        managed_rule_group_statement {
          vendor_name = "AWS"
          name        = rule.key
        }
      }
      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = rule.key
        sampled_requests_enabled   = true
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = local.name
    sampled_requests_enabled   = true
  }
}

resource "aws_cloudwatch_log_group" "waf" {
  count = local.n

  #checkov:skip=CKV_AWS_338:Demo temporal; el modulo de produccion retiene 365 dias (2026-12-28, PublicAlex)
  name              = "aws-waf-logs-${local.name}"
  retention_in_days = 7
  kms_key_id        = aws_kms_key.this["logs"].arn
}

resource "aws_wafv2_web_acl_logging_configuration" "app" {
  count = local.n

  resource_arn            = aws_wafv2_web_acl.app[0].arn
  log_destination_configs = [aws_cloudwatch_log_group.waf[0].arn]
  redacted_fields {
    single_header {
      name = "authorization"
    }
  }
}

output "url" {
  value = local.app ? "https://${aws_cloudfront_distribution.app[0].domain_name}" : null
}
