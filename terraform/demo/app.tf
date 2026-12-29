# Fase 2: solo se crea cuando hay una imagen que desplegar.
locals {
  app      = var.app_image_tar != null
  n        = local.app ? 1 : 0
  app_port = 8000
  stage    = "demo"
}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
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
  for_each = local.app ? { app = "Servidor de la API", endpoints = "VPC endpoints", proxy = "Puente de API Gateway" } : {}

  #checkov:skip=CKV2_AWS_5:Falso positivo por for_each (2026-12-28, PublicAlex)
  name        = "${local.name}-${each.key}"
  description = each.value
  vpc_id      = aws_vpc.this[0].id
}

resource "aws_vpc_security_group_ingress_rule" "app" {
  count = local.n

  security_group_id            = aws_security_group.this["app"].id
  referenced_security_group_id = aws_security_group.this["proxy"].id
  description                  = "API desde el puente de API Gateway"
  ip_protocol                  = "tcp"
  from_port                    = local.app_port
  to_port                      = local.app_port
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
    ignore_changes = all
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
    stage     = local.stage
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
