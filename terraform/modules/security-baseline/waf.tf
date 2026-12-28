locals {
  web_acls = { cloudfront = "CLOUDFRONT", alb = "REGIONAL" }

  managed_rules = {
    AWSManagedRulesSQLiRuleSet           = { priority = 10, count = [] }
    AWSManagedRulesKnownBadInputsRuleSet = { priority = 20, count = [] }
    # Todo el CRS bloquea salvo SizeRestrictions_BODY: los lotes de telemetria superan 8 KB.
    # Se mantiene en COUNT hasta medir falsos positivos; el tamano se limita en la aplicacion.
    AWSManagedRulesCommonRuleSet = { priority = 30, count = ["SizeRestrictions_BODY"] }
  }
}

resource "aws_wafv2_ip_set" "geo_exceptions" {
  name               = "${var.name}-geo-exceptions"
  scope              = "CLOUDFRONT"
  ip_address_version = "IPV4"
  addresses          = var.geo_exception_cidrs
}

resource "aws_wafv2_web_acl" "this" {
  #checkov:skip=CKV_AWS_192:Falso positivo por bloque dynamic - KnownBadInputs en BLOCK verificado sobre el plan en scripts/check_plan.py (2026-12-28, PublicAlex)
  for_each = local.web_acls

  name  = "${var.name}-${each.key}"
  scope = each.value

  default_action {
    allow {}
  }

  # Geo y rate limit solo en el borde: alli la IP de origen es la real. El ALB recibe IPs de CloudFront
  # y X-Forwarded-For es falsificable; ademas, su SG solo acepta trafico de CloudFront.
  dynamic "rule" {
    for_each = each.key == "cloudfront" ? [1] : []
    content {
      name     = "geo-restriction"
      priority = 1
      action {
        block {}
      }
      statement {
        and_statement {
          statement {
            not_statement {
              statement {
                geo_match_statement {
                  country_codes = var.allowed_countries
                }
              }
            }
          }
          # La excepcion solo evita el bloqueo por pais; el resto de reglas se sigue evaluando.
          statement {
            not_statement {
              statement {
                ip_set_reference_statement {
                  arn = aws_wafv2_ip_set.geo_exceptions.arn
                }
              }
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
  }

  dynamic "rule" {
    for_each = each.key == "cloudfront" ? [1] : []
    content {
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
  }

  dynamic "rule" {
    for_each = local.managed_rules
    content {
      name     = rule.key
      priority = rule.value.priority
      override_action {
        none {}
      }
      statement {
        managed_rule_group_statement {
          vendor_name = "AWS"
          name        = rule.key
          dynamic "rule_action_override" {
            for_each = rule.value.count
            content {
              name = rule_action_override.value
              action_to_use {
                count {}
              }
            }
          }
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
    metric_name                = "${var.name}-${each.key}"
    sampled_requests_enabled   = true
  }
}

resource "aws_wafv2_web_acl_association" "alb" {
  resource_arn = aws_lb.this.arn
  web_acl_arn  = aws_wafv2_web_acl.this["alb"].arn
}

# El prefijo aws-waf-logs- es obligatorio.
resource "aws_cloudwatch_log_group" "waf" {
  for_each = local.web_acls

  name              = "aws-waf-logs-${var.name}-${each.key}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.this["logs"].arn
}

resource "aws_wafv2_web_acl_logging_configuration" "this" {
  for_each = local.web_acls

  resource_arn            = aws_wafv2_web_acl.this[each.key].arn
  log_destination_configs = [aws_cloudwatch_log_group.waf[each.key].arn]
  redacted_fields {
    single_header {
      name = "authorization"
    }
  }
}
