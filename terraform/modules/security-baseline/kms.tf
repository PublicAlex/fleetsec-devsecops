locals {
  account_root = "arn:aws:iam::${var.account_id}:root"

  # Una CMK por servicio: comprometer una no expone los datos de las demas.
  kms_keys = {
    rds  = []
    s3   = []
    ecs  = []
    logs = ["cloudtrail.amazonaws.com", "delivery.logs.amazonaws.com", "config.amazonaws.com", "events.amazonaws.com", "cloudwatch.amazonaws.com"]
  }
}

data "aws_iam_policy_document" "kms" {
  for_each = local.kms_keys

  #checkov:skip=CKV_AWS_109:Key policy - el recurso "*" es la propia clave (2026-12-28, PublicAlex)
  #checkov:skip=CKV_AWS_111:Key policy - el recurso "*" es la propia clave (2026-12-28, PublicAlex)
  #checkov:skip=CKV_AWS_356:Key policy - el recurso "*" es la propia clave (2026-12-28, PublicAlex)

  # Delega en IAM dentro de la cuenta. En una key policy, Resource "*" significa "esta clave".
  statement {
    sid       = "AccountAdministration"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = [local.account_root]
    }
  }

  dynamic "statement" {
    for_each = length(each.value) > 0 ? [1] : []
    content {
      sid       = "AwsLogServices"
      actions   = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
      resources = ["*"]
      principals {
        type        = "Service"
        identifiers = each.value
      }
      # Evita el "confused deputy": solo servicios que actuan para esta cuenta.
      condition {
        test     = "StringEquals"
        variable = "aws:SourceAccount"
        values   = [var.account_id]
      }
    }
  }

  # CloudWatch Logs se acota por contexto de cifrado, no por aws:SourceAccount.
  dynamic "statement" {
    for_each = each.key == "logs" ? [1] : []
    content {
      sid       = "CloudWatchLogs"
      actions   = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
      resources = ["*"]
      principals {
        type        = "Service"
        identifiers = ["logs.${var.region}.amazonaws.com"]
      }
      condition {
        test     = "ArnLike"
        variable = "kms:EncryptionContext:aws:logs:arn"
        values   = ["arn:aws:logs:${var.region}:${var.account_id}:log-group:*"]
      }
    }
  }
}

resource "aws_kms_key" "this" {
  for_each = local.kms_keys

  description             = "${var.name} CMK ${each.key}"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.kms[each.key].json
}

resource "aws_kms_alias" "this" {
  for_each = local.kms_keys

  name          = "alias/${var.name}-${each.key}"
  target_key_id = aws_kms_key.this[each.key].key_id
}
