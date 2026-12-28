variable "name" {
  description = "Prefijo de los recursos."
  type        = string
}

variable "environment" {
  type = string
}

variable "account_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id debe tener 12 digitos."
  }
}

variable "region" {
  type = string
  validation {
    condition     = var.region == "us-east-1"
    error_message = "WAF para CloudFront y su CMK de logs deben vivir en us-east-1."
  }
}

variable "azs" {
  type = list(string)
  validation {
    condition     = length(var.azs) >= 2
    error_message = "Se requieren al menos 2 zonas de disponibilidad."
  }
}

variable "vpc_cidr" {
  type    = string
  default = "10.0.0.0/16"
}

variable "app_port" {
  type    = number
  default = 8000
}

variable "log_retention_days" {
  description = "Retencion en CloudWatch Logs. No bloquea: los grupos se pueden borrar en cualquier momento."
  type        = number
  default     = 365
}

variable "object_lock_days" {
  description = "Dias de bloqueo COMPLIANCE del bucket de logs. Es irreversible por objeto, ni root puede acortarlo."
  type        = number
  default     = 30
  validation {
    condition     = var.object_lock_days >= 1 && var.object_lock_days <= 30
    error_message = "object_lock_days debe estar entre 1 y 30: el bloqueo COMPLIANCE no se puede deshacer."
  }
}

variable "services" {
  description = "Servicios ECS y el prefijo de S3 al que accede cada uno."
  type        = map(object({ s3_prefix = string, s3_actions = list(string), needs_db = bool }))
  default = {
    telemetry-api = { s3_prefix = "telemetry", s3_actions = ["s3:GetObject", "s3:PutObject"], needs_db = true }
    reports       = { s3_prefix = "reports", s3_actions = ["s3:GetObject"], needs_db = false }
  }
}

variable "cloudfront_prefix_list_id" {
  description = "Prefix list gestionada com.amazonaws.global.cloudfront.origin-facing de la region. Verificar antes de aplicar."
  type        = string
  default     = "pl-3b927c52"
}

variable "certificate_arn" {
  description = "Certificado ACM para CloudFront y ALB. El valor por defecto es ficticio."
  type        = string
  default     = "arn:aws:acm:us-east-1:123456789012:certificate/00000000-0000-0000-0000-000000000000"
}

variable "api_domain" {
  type    = string
  default = "api.fleetsec.example"
}

variable "origin_domain" {
  description = "Nombre DNS del ALB cubierto por el certificado."
  type        = string
  default     = "origin.fleetsec.example"
}

variable "allowed_countries" {
  type    = list(string)
  default = ["CO", "PE", "US"]
}

variable "geo_exception_cidrs" {
  description = "IPs fijas aprobadas para usuarios legitimos fuera de los paises permitidos."
  type        = list(string)
  default     = []
}

variable "security_email" {
  type    = string
  default = "seguridad@fleetsec.example"
}

variable "guardduty_regions" {
  description = "Regiones habilitadas por defecto en una cuenta AWS. Agregar las opt-in que se activen."
  type        = set(string)
  default = [
    "us-east-1", "us-east-2", "us-west-1", "us-west-2", "ca-central-1", "sa-east-1",
    "eu-central-1", "eu-west-1", "eu-west-2", "eu-west-3", "eu-north-1",
    "ap-south-1", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-southeast-1", "ap-southeast-2",
  ]
}

variable "threat_intel_ips" {
  description = "IPs maliciosas que se cargan como Threat Intel Set de GuardDuty."
  type        = list(string)
  default     = []
}
