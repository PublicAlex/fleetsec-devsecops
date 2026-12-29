# Entrada publica: API Gateway + WAF -> Lambda en la VPC -> servidor privado.
# AWS no habilito CloudFront ni balanceadores en esta cuenta (ADR-09).

data "archive_file" "proxy" {
  type        = "zip"
  source_file = "${path.module}/proxy.py"
  output_path = "${path.module}/.terraform/proxy.zip"
}

resource "aws_iam_role" "proxy" {
  count = local.n

  name = "${local.name}-proxy"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

# Solo escribir logs y usar una interfaz de red en la VPC.
resource "aws_iam_role_policy_attachment" "proxy" {
  count = local.n

  role       = aws_iam_role.proxy[0].name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

resource "aws_cloudwatch_log_group" "proxy" {
  count = local.n

  #checkov:skip=CKV_AWS_338:Demo temporal; el modulo de produccion retiene 365 dias (2026-12-29, PublicAlex)
  name              = "/aws/lambda/${local.name}-proxy"
  retention_in_days = 7
  kms_key_id        = aws_kms_key.this["logs"].arn
}

resource "aws_lambda_function" "proxy" {
  count = local.n

  #checkov:skip=CKV_AWS_50:Demo temporal; bastan los logs (2026-12-29, PublicAlex)
  #checkov:skip=CKV_AWS_115:El limite de peticiones se aplica en API Gateway (2026-12-29, PublicAlex)
  #checkov:skip=CKV_AWS_116:Invocacion sincrona; no hay eventos que reintentar (2026-12-29, PublicAlex)
  #checkov:skip=CKV_AWS_173:Las variables no son secretas, solo la IP privada y el puerto (2026-12-29, PublicAlex)
  #checkov:skip=CKV_AWS_272:Demo temporal; el codigo sale de este repositorio (2026-12-29, PublicAlex)
  function_name    = "${local.name}-proxy"
  role             = aws_iam_role.proxy[0].arn
  runtime          = "python3.13"
  handler          = "proxy.handler"
  filename         = data.archive_file.proxy.output_path
  source_code_hash = data.archive_file.proxy.output_base64sha256
  timeout          = 15
  memory_size      = 256

  vpc_config {
    subnet_ids         = [aws_subnet.app[0].id]
    security_group_ids = [aws_security_group.this["proxy"].id]
  }
  environment {
    variables = { TARGET_HOST = aws_instance.app[0].private_ip, TARGET_PORT = local.app_port }
  }
  depends_on = [aws_iam_role_policy_attachment.proxy, aws_cloudwatch_log_group.proxy]
}

resource "aws_vpc_security_group_egress_rule" "proxy" {
  count = local.n

  security_group_id            = aws_security_group.this["proxy"].id
  referenced_security_group_id = aws_security_group.this["app"].id
  description                  = "Hacia la API"
  ip_protocol                  = "tcp"
  from_port                    = local.app_port
  to_port                      = local.app_port
}

resource "aws_lambda_permission" "proxy" {
  count = local.n

  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.proxy[0].function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_api_gateway_rest_api.app[0].execution_arn}/${local.stage}/*"
}

resource "aws_api_gateway_rest_api" "app" {
  count = local.n

  name = local.name
  endpoint_configuration {
    types = ["REGIONAL"]
  }
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_api_gateway_resource" "proxy" {
  count = local.n

  rest_api_id = aws_api_gateway_rest_api.app[0].id
  parent_id   = aws_api_gateway_rest_api.app[0].root_resource_id
  path_part   = "{proxy+}"
}

locals {
  routes = local.app ? {
    root  = aws_api_gateway_rest_api.app[0].root_resource_id
    proxy = aws_api_gateway_resource.proxy[0].id
  } : {}
}

resource "aws_api_gateway_method" "app" {
  for_each = local.routes

  #checkov:skip=CKV_AWS_59:API publica; la app exige JWT en cada ruta privada (2026-12-29, PublicAlex)
  #checkov:skip=CKV2_AWS_53:La app valida cada peticion con modelos estrictos (2026-12-29, PublicAlex)
  rest_api_id   = aws_api_gateway_rest_api.app[0].id
  resource_id   = each.value
  http_method   = "ANY"
  authorization = "NONE"
}

resource "aws_api_gateway_integration" "app" {
  for_each = local.routes

  rest_api_id             = aws_api_gateway_rest_api.app[0].id
  resource_id             = each.value
  http_method             = aws_api_gateway_method.app[each.key].http_method
  type                    = "AWS_PROXY"
  integration_http_method = "POST"
  uri                     = aws_lambda_function.proxy[0].invoke_arn
}

resource "aws_api_gateway_deployment" "app" {
  count = local.n

  rest_api_id = aws_api_gateway_rest_api.app[0].id
  triggers    = { config = sha1(jsonencode([local.routes, aws_lambda_function.proxy[0].invoke_arn])) }
  depends_on  = [aws_api_gateway_integration.app]
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_api_gateway_stage" "app" {
  count = local.n

  #checkov:skip=CKV_AWS_73:Demo temporal; bastan los logs de la app y del WAF (2026-12-29, PublicAlex)
  #checkov:skip=CKV_AWS_76:El WAF registra cada peticion (2026-12-29, PublicAlex)
  #checkov:skip=CKV2_AWS_4:El WAF registra cada peticion (2026-12-29, PublicAlex)
  #checkov:skip=CKV_AWS_120:La API responde datos por usuario; no se deben guardar en cache (2026-12-29, PublicAlex)
  #checkov:skip=CKV2_AWS_51:API publica sin certificados de cliente (2026-12-29, PublicAlex)
  #checkov:skip=CKV2_AWS_77:Falso positivo por bloque dynamic; KnownBadInputs esta en BLOCK (2026-12-29, PublicAlex)
  rest_api_id   = aws_api_gateway_rest_api.app[0].id
  deployment_id = aws_api_gateway_deployment.app[0].id
  stage_name    = local.stage
}

# Techo global de peticiones: protege el servidor y el gasto.
resource "aws_api_gateway_method_settings" "app" {
  count = local.n

  #checkov:skip=CKV_AWS_225:La API responde datos por usuario; no se deben guardar en cache (2026-12-29, PublicAlex)
  #checkov:skip=CKV_AWS_308:La API no usa cache (2026-12-29, PublicAlex)
  rest_api_id = aws_api_gateway_rest_api.app[0].id
  stage_name  = aws_api_gateway_stage.app[0].stage_name
  method_path = "*/*"
  settings {
    throttling_rate_limit  = 20
    throttling_burst_limit = 40
  }
}

resource "aws_wafv2_web_acl_association" "app" {
  count = local.n

  resource_arn = aws_api_gateway_stage.app[0].arn
  web_acl_arn  = aws_wafv2_web_acl.app[0].arn
}

resource "aws_wafv2_web_acl" "app" {
  count = local.n

  #checkov:skip=CKV_AWS_192:Falso positivo por bloque dynamic; KnownBadInputs esta en BLOCK (2026-12-28, PublicAlex)
  name  = local.name
  scope = "REGIONAL"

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
            positional_constraint = "CONTAINS" # la ruta incluye el prefijo de la etapa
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

# Sin contar el credito: si no, el gasto aparece en cero hasta que se agota.
resource "aws_budgets_budget" "demo" {
  count = var.alert_email == null ? 0 : 1

  name         = local.name
  budget_type  = "COST"
  limit_amount = "40"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"
  cost_types {
    include_credit = false
  }
  dynamic "notification" {
    for_each = [50, 100]
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.alert_email]
    }
  }
}

output "url" {
  value = one(aws_api_gateway_stage.app[*].invoke_url)
}
