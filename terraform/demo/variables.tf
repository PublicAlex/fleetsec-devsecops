variable "aws_profile" {
  type    = string
  default = null
}

variable "alert_email" {
  description = "Correo que recibe las alarmas. Definir en terraform.tfvars, que no se versiona. Con null no se suscribe a nadie."
  type        = string
  default     = null
}

variable "app_image_tar" {
  description = "Ruta a la imagen exportada con `docker save | gzip`. Con null solo se crea la base de seguridad (fase 1)."
  type        = string
  default     = null
}

variable "allowed_countries" {
  type    = list(string)
  default = ["CO", "PE", "US"]
}
