terraform {
  required_version = ">= 1.11.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
  }
}

# Region fija: WAF para CloudFront solo existe en us-east-1.
provider "aws" {
  region  = "us-east-1"
  profile = var.aws_profile

  default_tags {
    tags = { Project = "fleetsec", Environment = "demo", ManagedBy = "terraform" }
  }
}
