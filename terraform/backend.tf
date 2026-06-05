terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
  cloud {
    organization = "example"
    workspaces {
      name = "example"
    }
  }
  required_version = ">= 1.5.0"
}
