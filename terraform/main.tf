# Sin cuenta AWS real: las credenciales ficticias permiten ejecutar `plan` sin llamadas a la API.
# Para un despliegue real, eliminar los skip_* y las claves, y usar un rol asumido (OIDC).
provider "aws" {
  region                      = var.region
  access_key                  = "mock"
  secret_key                  = "mock"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true

  default_tags {
    tags = { Project = "fleetsec", Environment = var.environment, ManagedBy = "terraform" }
  }
}

module "security_baseline" {
  source = "./modules/security-baseline"

  name        = "fleetsec-${var.environment}"
  account_id  = var.account_id
  region      = var.region
  azs         = var.azs
  environment = var.environment

  threat_intel_ips = compact(split("\n", file("${path.root}/../incident-response/threat-intel/fleetsec-threat-intel.txt")))
}
