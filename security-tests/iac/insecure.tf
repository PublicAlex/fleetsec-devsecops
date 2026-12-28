# Caso negativo: el pipeline comprueba que Checkov SI bloquea esto. Nunca se despliega.
resource "aws_security_group" "insecure" {
  name        = "insecure"
  description = "SSH y RDP abiertos a internet"

}

resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.insecure.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}

resource "aws_vpc_security_group_ingress_rule" "rdp" {
  security_group_id = aws_security_group.insecure.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 3389
  to_port           = 3389
}
