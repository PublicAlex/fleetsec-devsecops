variable "region" {
  type    = string
  default = "us-east-1"
}

variable "environment" {
  type    = string
  default = "prod"
}

variable "account_id" {
  description = "Cuenta AWS de destino. El valor por defecto es el ficticio de la documentacion de AWS."
  type        = string
  default     = "123456789012"
}

variable "azs" {
  type    = list(string)
  default = ["us-east-1a", "us-east-1b"]
}
