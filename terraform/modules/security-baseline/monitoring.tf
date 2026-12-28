resource "aws_sns_topic" "alerts" {
  name              = "${var.name}-security-alerts"
  kms_master_key_id = aws_kms_key.this["logs"].arn
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.security_email
}

data "aws_iam_policy_document" "alerts" {
  statement {
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com", "events.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = data.aws_iam_policy_document.alerts.json
}

# --- CloudTrail ---

resource "aws_cloudwatch_log_group" "trail" {
  name              = "/${var.name}/cloudtrail"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.this["logs"].arn
}

data "aws_iam_policy_document" "service_assume" {
  for_each = { cloudtrail = "cloudtrail.amazonaws.com", config = "config.amazonaws.com", events = "events.amazonaws.com" }

  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = [each.value]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_iam_role" "trail" {
  name               = "${var.name}-cloudtrail"
  assume_role_policy = data.aws_iam_policy_document.service_assume["cloudtrail"].json
}

data "aws_iam_policy_document" "trail" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.trail.arn}:*"]
  }
}

resource "aws_iam_role_policy" "trail" {
  name   = "write-trail"
  role   = aws_iam_role.trail.id
  policy = data.aws_iam_policy_document.trail.json
}

resource "aws_cloudtrail" "this" {
  #checkov:skip=CKV_AWS_252:Las alertas salen de los metric filters y no de un aviso por archivo entregado (2026-12-28, PublicAlex)
  name                          = var.name
  s3_bucket_name                = aws_s3_bucket.this["logs"].id
  s3_key_prefix                 = "cloudtrail"
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.this["logs"].arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.trail.arn

  # Sin eventos de datos, los 387 GetObject del incidente no quedarian registrados.
  event_selector {
    read_write_type           = "All"
    include_management_events = true
    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.this["data"].arn}/"]
    }
  }

  depends_on = [aws_s3_bucket_policy.this]
}

locals {
  alarms = {
    root-login           = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
    iam-changes          = "{ ($.eventSource = \"iam.amazonaws.com\") && (($.eventName = \"Attach*\") || ($.eventName = \"Detach*\") || ($.eventName = \"Put*Policy\") || ($.eventName = \"Delete*\") || ($.eventName = \"Create*\") || ($.eventName = \"Update*\")) }"
    sg-changes           = "{ ($.eventName = \"AuthorizeSecurityGroup*\") || ($.eventName = \"RevokeSecurityGroup*\") || ($.eventName = \"CreateSecurityGroup\") || ($.eventName = \"DeleteSecurityGroup\") || ($.eventName = \"ModifySecurityGroupRules\") }"
    disable-key-rotation = "{ ($.eventSource = \"kms.amazonaws.com\") && (($.eventName = \"DisableKeyRotation\") || ($.eventName = \"DisableKey\") || ($.eventName = \"ScheduleKeyDeletion\")) }"
    trail-tampering      = "{ ($.eventName = \"DeleteTrail\") || ($.eventName = \"StopLogging\") || ($.eventName = \"UpdateTrail\") }"
  }
}

resource "aws_cloudwatch_log_metric_filter" "this" {
  for_each = local.alarms

  name           = each.key
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = each.value
  metric_transformation {
    name      = each.key
    namespace = "${var.name}/security"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "this" {
  for_each = local.alarms

  alarm_name          = "${var.name}-${each.key}"
  alarm_description   = "CloudTrail: ${each.key}"
  namespace           = "${var.name}/security"
  metric_name         = aws_cloudwatch_log_metric_filter.this[each.key].name
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# --- AWS Config ---

resource "aws_iam_role" "config" {
  name               = "${var.name}-config"
  assume_role_policy = data.aws_iam_policy_document.service_assume["config"].json
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

data "aws_iam_policy_document" "config" {
  statement {
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.this["access"].arn}/config/AWSLogs/${var.account_id}/*"]
  }
  statement {
    actions   = ["s3:GetBucketAcl", "s3:ListBucket"]
    resources = [aws_s3_bucket.this["access"].arn]
  }
}

resource "aws_iam_role_policy" "config" {
  name   = "deliver"
  role   = aws_iam_role.config.id
  policy = data.aws_iam_policy_document.config.json
}

resource "aws_config_configuration_recorder" "this" {
  name     = var.name
  role_arn = aws_iam_role.config.arn
  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "this" {
  # Config no admite buckets con retencion por defecto de Object Lock: entrega en "access".
  name           = var.name
  s3_bucket_name = aws_s3_bucket.this["access"].bucket
  s3_key_prefix  = "config"
  depends_on     = [aws_config_configuration_recorder.this]
}

resource "aws_config_configuration_recorder_status" "this" {
  name       = aws_config_configuration_recorder.this.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.this]
}

resource "aws_config_config_rule" "this" {
  for_each = {
    cloudtrail-enabled               = "CLOUD_TRAIL_ENABLED"
    encrypted-volumes                = "ENCRYPTED_VOLUMES"
    guardduty-enabled-centralized    = "GUARDDUTY_ENABLED_CENTRALIZED"
    s3-bucket-public-read-prohibited = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
    iam-password-policy              = "IAM_PASSWORD_POLICY"
    root-account-mfa-enabled         = "ROOT_ACCOUNT_MFA_ENABLED"
    iam-root-access-key-check        = "IAM_ROOT_ACCESS_KEY_CHECK"
  }

  name = each.key
  source {
    owner             = "AWS"
    source_identifier = each.value
  }
  # Sin estos parametros la regla evalua los valores por defecto de AWS y no la politica exigida.
  input_parameters = each.key == "iam-password-policy" ? jsonencode({
    MinimumPasswordLength      = "14"
    MaxPasswordAge             = "90"
    PasswordReusePrevention    = "24"
    RequireUppercaseCharacters = "true"
    RequireLowercaseCharacters = "true"
    RequireNumbers             = "true"
    RequireSymbols             = "true"
  }) : null
  depends_on = [aws_config_configuration_recorder.this]
}

resource "aws_ebs_encryption_by_default" "this" {
  enabled = true
}

# --- GuardDuty en todas las regiones ---

resource "aws_guardduty_detector" "this" {
  #checkov:skip=CKV2_AWS_3:Falso positivo por for_each - un detector por region verificado sobre el plan en scripts/check_plan.py (2026-12-28, PublicAlex)
  for_each = var.guardduty_regions

  region                       = each.key
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

resource "aws_guardduty_detector_feature" "this" {
  for_each = {
    for p in setproduct(var.guardduty_regions, ["S3_DATA_EVENTS", "EBS_MALWARE_PROTECTION"]) : "${p[0]}/${p[1]}" => { region = p[0], feature = p[1] }
  }

  region      = each.value.region
  detector_id = aws_guardduty_detector.this[each.value.region].id
  name        = each.value.feature
  status      = "ENABLED"
}

# IOCs propios. GuardDuty acepta un archivo de texto con una IP por linea, en la misma region del detector.
resource "aws_s3_object" "threat_intel" {
  #checkov:skip=CKV_AWS_186:Lista publica de IOCs - el bucket ya cifra con SSE-S3 (2026-12-28, PublicAlex)
  count = length(var.threat_intel_ips) > 0 ? 1 : 0

  bucket       = aws_s3_bucket.this["access"].id
  key          = "threat-intel/fleetsec-threat-intel.txt"
  content      = "${join("\n", var.threat_intel_ips)}\n"
  content_type = "text/plain"
}

resource "aws_guardduty_threatintelset" "this" {
  count = length(var.threat_intel_ips) > 0 ? 1 : 0

  name        = "${var.name}-iocs"
  detector_id = aws_guardduty_detector.this[var.region].id
  format      = "TXT"
  location    = "https://s3.amazonaws.com/${aws_s3_object.threat_intel[0].bucket}/${aws_s3_object.threat_intel[0].key}"
  activate    = true
}

# EventBridge solo entrega a SNS en su propia region: las demas reenvian al bus central.
resource "aws_cloudwatch_event_rule" "guardduty_high" {
  for_each = var.guardduty_regions

  region      = each.key
  name        = "${var.name}-guardduty-high"
  description = "GuardDuty: severidad HIGH o superior y credenciales IAM usadas desde fuera"
  # ConsoleLoginSuccess.B es MEDIUM: solo con HIGH, el breach se conoce 2 horas despues (incident-response/rca.md).
  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail = {
      "$or" = [
        { severity = [{ numeric = [">=", 7] }] },
        { type = [{ prefix = "UnauthorizedAccess:IAMUser/" }] },
      ]
    }
  })
}

locals {
  central_bus = "arn:aws:events:${var.region}:${var.account_id}:event-bus/default"
}

resource "aws_iam_role" "events" {
  name               = "${var.name}-events-forwarder"
  assume_role_policy = data.aws_iam_policy_document.service_assume["events"].json
}

data "aws_iam_policy_document" "events" {
  statement {
    actions   = ["events:PutEvents"]
    resources = [local.central_bus]
  }
}

resource "aws_iam_role_policy" "events" {
  name   = "forward"
  role   = aws_iam_role.events.id
  policy = data.aws_iam_policy_document.events.json
}

resource "aws_cloudwatch_event_target" "guardduty" {
  for_each = var.guardduty_regions

  region   = each.key
  rule     = aws_cloudwatch_event_rule.guardduty_high[each.key].name
  arn      = each.key == var.region ? aws_sns_topic.alerts.arn : local.central_bus
  role_arn = each.key == var.region ? null : aws_iam_role.events.arn
}

# --- Security Hub ---

resource "aws_securityhub_account" "this" {
  enable_default_standards = false
}

resource "aws_securityhub_standards_subscription" "this" {
  for_each = {
    fsbp = "aws-foundational-security-best-practices/v/1.0.0"
    cis  = "cis-aws-foundations-benchmark/v/1.4.0"
  }

  standards_arn = "arn:aws:securityhub:${var.region}::standards/${each.value}"
  depends_on    = [aws_securityhub_account.this]
}
