# Despliegue desde GitHub Actions con OIDC: permiso temporal, sin claves guardadas.
variable "github_subject" {
  description = "Sujeto OIDC autorizado. Incluye los ID inmutables de la cuenta y del repositorio: recrear uno con el mismo nombre no da acceso."
  type        = string
  default     = "repo:PublicAlex@181747224/fleetsec-devsecops@1515252842:environment:staging"
}

resource "aws_iam_openid_connect_provider" "github" {
  count = local.n

  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

resource "aws_iam_role" "deploy" {
  count = local.n

  name                 = "${local.name}-deploy"
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github[0].arn }
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = var.github_subject
        }
      }
    }]
  })
}

# Solo publicar versiones y leer los logs de la API para comprobar el resultado.
resource "aws_iam_role_policy" "deploy" {
  count = local.n

  name = "deploy"
  role = aws_iam_role.deploy[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "s3:PutObject", Resource = "${aws_s3_bucket.this["data"].arn}/releases/*" },
      { Effect = "Allow", Action = "logs:FilterLogEvents", Resource = "${aws_cloudwatch_log_group.app[0].arn}:*" },
      {
        Effect    = "Allow", Action = "kms:GenerateDataKey", Resource = aws_kms_key.this["data"].arn
        Condition = { StringEquals = { "kms:ViaService" = "s3.${local.region}.amazonaws.com" } }
      },
    ]
  })
}

output "deploy_role_arn" {
  value = one(aws_iam_role.deploy[*].arn)
}

output "deploy_bucket" {
  value = aws_s3_bucket.this["data"].id
}
