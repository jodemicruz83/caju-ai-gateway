variable "hostinger_api_token" {
  description = "Hostinger API token. Prefer exporting HOSTINGER_API_TOKEN instead of writing it to a file."
  type        = string
  sensitive   = true
  default     = null
}

variable "plan" {
  description = "VPS plan identifier (see the hostinger_vps_plans data source), for example hostingercom-vps-kvm2-usd-1m."
  type        = string
}

variable "data_center_id" {
  description = "Data center ID (see the hostinger_vps_data_centers data source)."
  type        = number
}

variable "template_id" {
  description = "OS template ID for an Ubuntu LTS image (see the hostinger_vps_templates data source)."
  type        = number
}

variable "hostname" {
  description = "Fully qualified hostname assigned to the VPS, for example vps.example.com."
  type        = string

  validation {
    condition     = can(regex("^([a-zA-Z0-9-]+\\.)+[a-zA-Z]{2,}$", var.hostname))
    error_message = "hostname must be a valid FQDN, for example vps.example.com."
  }
}

variable "root_password" {
  description = "Optional root password (8-100 characters). Leave null to let the provider generate one. SSH key login is the intended access method."
  type        = string
  sensitive   = true
  default     = null
}

variable "ssh_public_key" {
  description = "SSH public key installed on the VPS, for example ssh-ed25519 AAAA... admin@example.com."
  type        = string
}

variable "ssh_key_name" {
  description = "Friendly name for the SSH public key in the Hostinger account."
  type        = string
  default     = "caju-ai-gateway"
}

variable "ssh_allowed_cidrs" {
  description = "Source CIDRs allowed to reach SSH (port 22). Use your own admin IP, for example 203.0.113.10/32."
  type        = list(string)

  validation {
    condition     = length(var.ssh_allowed_cidrs) > 0 && alltrue([for c in var.ssh_allowed_cidrs : can(cidrnetmask(c))])
    error_message = "ssh_allowed_cidrs must contain at least one valid IPv4 CIDR."
  }
}

variable "domain_name" {
  description = "Public DNS name served over HTTPS by Caddy, for example gateway.example.com. Point its A record at the VPS IPv4 address."
  type        = string

  validation {
    condition     = can(regex("^([a-zA-Z0-9-]+\\.)+[a-zA-Z]{2,}$", var.domain_name))
    error_message = "domain_name must be a valid DNS name, for example gateway.example.com."
  }
}

variable "acme_email" {
  description = "Contact email registered with Let's Encrypt for certificate notices."
  type        = string
}

variable "repository_url" {
  description = "Git URL of the Caju AI Gateway repository cloned onto the VPS."
  type        = string
  default     = "https://github.com/example/caju-ai-gateway.git"
}

variable "repository_ref" {
  description = "Git branch or tag to deploy."
  type        = string
  default     = "main"
}

variable "guardrails_encrypt_key" {
  description = "Optional value for GUARDRAILS_ENCRYPT_KEY. Leave null to generate a random secret on first boot."
  type        = string
  sensitive   = true
  default     = null
}

variable "caju_key_pepper" {
  description = "Optional value for CAJU_KEY_PEPPER. Leave null to generate a random secret on first boot."
  type        = string
  sensitive   = true
  default     = null
}

variable "caju_totp_encryption_key" {
  description = "Optional value for CAJU_TOTP_ENCRYPTION_KEY. Leave null to generate a random secret on first boot."
  type        = string
  sensitive   = true
  default     = null
}

variable "caju_bootstrap_admin_key" {
  description = "Optional value for CAJU_BOOTSTRAP_ADMIN_KEY. Leave null to generate a random secret on first boot."
  type        = string
  sensitive   = true
  default     = null
}

variable "manage_dns_record" {
  description = "Create an A record for domain_name in a DNS zone hosted at Hostinger."
  type        = bool
  default     = false
}

variable "dns_zone" {
  description = "Hostinger DNS zone that owns domain_name, for example example.com. Required when manage_dns_record is true."
  type        = string
  default     = null
}

variable "dns_record_name" {
  description = "Record name relative to dns_zone, for example gateway (or @ for the zone apex)."
  type        = string
  default     = "gateway"
}

variable "dns_ttl" {
  description = "TTL in seconds for the optional DNS A record."
  type        = number
  default     = 300
}
