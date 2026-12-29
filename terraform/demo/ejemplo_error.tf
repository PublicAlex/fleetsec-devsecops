# SIMULACRO DE BREAK-GLASS: error a proposito para que gate bloquee. NO UNIR.
# EJEMPLO A PROPOSITO: SSH abierto a internet. El pipeline debe bloquearlo. No unir.
resource "aws_security_group" "ejemplo_error" {
  name        = "ejemplo-error"
  description = "Ejemplo que debe fallar"

  ingress {
    description = "SSH desde cualquier lugar"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
