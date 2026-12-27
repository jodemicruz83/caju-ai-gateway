terraform {
  required_version = ">= 1.6.0"

  required_providers {
    hostinger = {
      source = "hostinger/hostinger"
      # Pinned to the version verified against the Terraform Registry docs and provider source.
      version = "0.1.23"
    }
  }
}

provider "hostinger" {
  api_token = var.hostinger_api_token
}
