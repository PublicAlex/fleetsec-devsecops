locals {
  tiers = { public = 0, app = 1, data = 2 }

  subnets = merge([
    for tier, t in local.tiers : {
      for i, az in var.azs : "${tier}-${az}" => {
        tier = tier
        az   = az
        cidr = cidrsubnet(var.vpc_cidr, 8, t * 10 + i)
      }
    }
  ]...)

  subnet_ids = { for tier, _ in local.tiers : tier => [for k, s in local.subnets : aws_subnet.this[k].id if s.tier == tier] }
  app_cidrs  = [for s in local.subnets : s.cidr if s.tier == "app"]
}

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = var.name }
}

# Sin reglas: un recurso creado por error en el SG por defecto queda aislado.
resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_subnet" "this" {
  for_each = local.subnets

  vpc_id                  = aws_vpc.this.id
  cidr_block              = each.value.cidr
  availability_zone       = each.value.az
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.name}-${each.key}", Tier = each.value.tier }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
}

# Solo la capa publica tiene ruta a internet. No hay NAT: app y data salen por VPC endpoints,
# lo que corta la via de exfiltracion observada en el incidente (10.0.2.45 -> 185.220.101.22:443).
resource "aws_route_table" "this" {
  for_each = local.tiers

  vpc_id = aws_vpc.this.id
  tags   = { Name = "${var.name}-${each.key}" }
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.this["public"].id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route_table_association" "this" {
  for_each = local.subnets

  subnet_id      = aws_subnet.this[each.key].id
  route_table_id = aws_route_table.this[each.value.tier].id
}

# Subred data: solo PostgreSQL desde/hacia la capa app. Lo demas cae en el deny implicito.
resource "aws_network_acl" "data" {
  #checkov:skip=CKV2_AWS_1:Falso positivo - subnet_ids se calcula con for_each (2026-12-28, PublicAlex)
  vpc_id     = aws_vpc.this.id
  subnet_ids = local.subnet_ids["data"]
  tags       = { Name = "${var.name}-data" }
}

resource "aws_network_acl_rule" "data_in" {
  count = length(var.azs)

  network_acl_id = aws_network_acl.data.id
  rule_number    = 100 + count.index
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = local.app_cidrs[count.index]
  from_port      = 5432
  to_port        = 5432
}

resource "aws_network_acl_rule" "data_out" {
  count = length(var.azs)

  network_acl_id = aws_network_acl.data.id
  rule_number    = 100 + count.index
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = local.app_cidrs[count.index]
  from_port      = 1024
  to_port        = 65535
}

resource "aws_security_group" "this" {
  for_each = {
    alb       = "ALB publico"
    app       = "Tareas ECS"
    db        = "RDS PostgreSQL"
    endpoints = "VPC endpoints"
  }

  #checkov:skip=CKV2_AWS_5:Falso positivo por for_each; el SG app lo consumen los servicios ECS via output (2026-12-28, PublicAlex)
  name        = "${var.name}-${each.key}"
  description = each.value
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "${var.name}-${each.key}" }
}

# El enunciado admite 0.0.0.0/0 en el ALB; se restringe a CloudFront para que nadie esquive el WAF del borde.
resource "aws_vpc_security_group_ingress_rule" "alb" {
  security_group_id = aws_security_group.this["alb"].id
  description       = "HTTPS desde CloudFront"
  prefix_list_id    = var.cloudfront_prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

locals {
  internal_flows = {
    alb-app       = { from = "alb", to = "app", port = var.app_port }
    app-db        = { from = "app", to = "db", port = 5432 }
    app-endpoints = { from = "app", to = "endpoints", port = 443 }
  }
}

resource "aws_vpc_security_group_ingress_rule" "internal" {
  for_each = local.internal_flows

  security_group_id            = aws_security_group.this[each.value.to].id
  referenced_security_group_id = aws_security_group.this[each.value.from].id
  description                  = "desde ${each.value.from}"
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}

resource "aws_vpc_security_group_egress_rule" "internal" {
  for_each = local.internal_flows

  security_group_id            = aws_security_group.this[each.value.from].id
  referenced_security_group_id = aws_security_group.this[each.value.to].id
  description                  = "hacia ${each.value.to}"
  ip_protocol                  = "tcp"
  from_port                    = each.value.port
  to_port                      = each.value.port
}

resource "aws_vpc_security_group_egress_rule" "app_s3" {
  security_group_id = aws_security_group.this["app"].id
  description       = "S3 por gateway endpoint"
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.this["app"].id]
}

resource "aws_vpc_endpoint" "interface" {
  for_each = toset(["ecr.api", "ecr.dkr", "logs", "secretsmanager", "kms"])

  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${var.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = local.subnet_ids["app"]
  security_group_ids  = [aws_security_group.this["endpoints"].id]
}

resource "aws_cloudwatch_log_group" "flow" {
  name              = "/${var.name}/vpc-flow-logs"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.this["logs"].arn
}

resource "aws_flow_log" "cloudwatch" {
  vpc_id               = aws_vpc.this.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.flow.arn
  iam_role_arn         = aws_iam_role.flow_logs.arn
}

resource "aws_flow_log" "s3" {
  vpc_id               = aws_vpc.this.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "${aws_s3_bucket.this["logs"].arn}/vpc-flow-logs/"
}
