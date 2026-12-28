resource "aws_s3_account_public_access_block" "this" {
  account_id              = var.account_id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

locals {
  buckets = {
    data = { name = "${var.name}-data-${var.account_id}", kms = "s3" }
    logs = { name = "${var.name}-logs-${var.account_id}", kms = "logs" }
    # Destino de access logs de S3/ALB (no admiten CMK ni Object Lock) y de AWS Config (no admite retencion por defecto).
    access = { name = "${var.name}-access-${var.account_id}", kms = null }
  }
}

resource "aws_s3_bucket" "this" {
  #checkov:skip=CKV_AWS_19:Falso positivo por for_each - cifrado en recurso aparte verificado sobre el plan en scripts/check_plan.py (2026-12-28, PublicAlex)
  for_each = local.buckets

  #checkov:skip=CKV2_AWS_62:No hay consumidores de eventos; la deteccion usa CloudTrail y GuardDuty (2026-12-28, PublicAlex)
  #checkov:skip=CKV_AWS_144:Replica entre regiones fuera de alcance; riesgo aceptado y listado en proximos pasos (2026-12-28, PublicAlex)
  #checkov:skip=CKV_AWS_145:Solo aplica al bucket access, cuyo servicio de entrega no soporta CMK (2026-12-28, PublicAlex)
  #checkov:skip=CKV_AWS_18:Falta solo en access, el destino de los registros; registrarse a si mismo crearia un bucle (2026-12-28, PublicAlex)
  bucket              = each.value.name
  object_lock_enabled = each.key == "logs"

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  for_each = local.buckets

  bucket                  = aws_s3_bucket.this[each.key].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "this" {
  for_each = local.buckets

  bucket = aws_s3_bucket.this[each.key].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  for_each = local.buckets

  bucket = aws_s3_bucket.this[each.key].id
  rule {
    bucket_key_enabled = each.value.kms != null
    apply_server_side_encryption_by_default {
      sse_algorithm     = each.value.kms == null ? "AES256" : "aws:kms"
      kms_master_key_id = each.value.kms == null ? null : aws_kms_key.this[each.value.kms].arn
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "this" {
  for_each = local.buckets

  bucket = aws_s3_bucket.this[each.key].id
  rule {
    id     = "archive"
    status = "Enabled"
    filter {}
    transition {
      days          = 180
      storage_class = "GLACIER"
    }
    noncurrent_version_transition {
      noncurrent_days = 180
      storage_class   = "GLACIER"
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
  depends_on = [aws_s3_bucket_versioning.this]
}

# COMPLIANCE: ni siquiera root puede borrar los logs antes de que venza la retencion.
resource "aws_s3_bucket_object_lock_configuration" "logs" {
  bucket = aws_s3_bucket.this["logs"].bucket
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.object_lock_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.this]
}

resource "aws_s3_bucket_logging" "this" {
  for_each = toset(["data", "logs"])

  bucket        = aws_s3_bucket.this[each.key].id
  target_bucket = aws_s3_bucket.this["access"].id
  target_prefix = "s3-access/${each.key}/"
}

data "aws_iam_policy_document" "bucket" {
  for_each = local.buckets

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.this[each.key].arn, "${aws_s3_bucket.this[each.key].arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  dynamic "statement" {
    for_each = each.key == "logs" ? [1] : []
    content {
      sid       = "LogServicesCheckBucket"
      actions   = ["s3:GetBucketAcl", "s3:ListBucket"]
      resources = [aws_s3_bucket.this["logs"].arn]
      principals {
        type        = "Service"
        identifiers = ["cloudtrail.amazonaws.com", "delivery.logs.amazonaws.com"]
      }
      condition {
        test     = "StringEquals"
        variable = "aws:SourceAccount"
        values   = [var.account_id]
      }
    }
  }

  dynamic "statement" {
    for_each = each.key == "logs" ? [1] : []
    content {
      sid       = "LogServicesWrite"
      actions   = ["s3:PutObject"]
      resources = ["${aws_s3_bucket.this["logs"].arn}/*"]
      principals {
        type        = "Service"
        identifiers = ["cloudtrail.amazonaws.com", "delivery.logs.amazonaws.com"]
      }
      condition {
        test     = "StringEquals"
        variable = "aws:SourceAccount"
        values   = [var.account_id]
      }
    }
  }

  dynamic "statement" {
    for_each = each.key == "access" ? [1] : []
    content {
      sid       = "AccessLogDelivery"
      actions   = ["s3:PutObject"]
      resources = ["${aws_s3_bucket.this["access"].arn}/s3-access/*"]
      principals {
        type        = "Service"
        identifiers = ["logging.s3.amazonaws.com"]
      }
      condition {
        test     = "StringEquals"
        variable = "aws:SourceAccount"
        values   = [var.account_id]
      }
    }
  }

  dynamic "statement" {
    for_each = each.key == "access" ? [1] : []
    content {
      sid       = "AlbLogDelivery"
      actions   = ["s3:PutObject"]
      resources = ["${aws_s3_bucket.this["access"].arn}/alb/AWSLogs/${var.account_id}/*"]
      principals {
        type        = "Service"
        identifiers = ["logdelivery.elasticloadbalancing.amazonaws.com"]
      }
    }
  }
}

resource "aws_s3_bucket_policy" "this" {
  for_each = local.buckets

  bucket     = aws_s3_bucket.this[each.key].id
  policy     = data.aws_iam_policy_document.bucket[each.key].json
  depends_on = [aws_s3_bucket_public_access_block.this]
}
