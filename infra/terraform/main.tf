locals {
  # Secrets are passed base64-encoded so no value can break the shell quoting of the bootstrap script.
  bootstrap = templatefile("${path.module}/templates/bootstrap.sh.tftpl", {
    domain_name_b64              = base64encode(var.domain_name)
    acme_email_b64               = base64encode(var.acme_email)
    repository_url_b64           = base64encode(var.repository_url)
    repository_ref_b64           = base64encode(var.repository_ref)
    ssh_allowed_cidrs_b64        = base64encode(join(",", var.ssh_allowed_cidrs))
    guardrails_encrypt_key_b64   = base64encode(coalesce(var.guardrails_encrypt_key, " "))
    caju_key_pepper_b64          = base64encode(coalesce(var.caju_key_pepper, " "))
    caju_totp_encryption_key_b64 = base64encode(coalesce(var.caju_totp_encryption_key, " "))
    caju_bootstrap_admin_key_b64 = base64encode(coalesce(var.caju_bootstrap_admin_key, " "))
  })
}

resource "hostinger_vps_ssh_key" "admin" {
  name = var.ssh_key_name
  key  = var.ssh_public_key
}

resource "hostinger_vps_post_install_script" "bootstrap" {
  name    = "caju-ai-gateway-bootstrap-${var.hostname}"
  content = local.bootstrap
}

resource "hostinger_vps" "gateway" {
  plan                   = var.plan
  data_center_id         = var.data_center_id
  template_id            = var.template_id
  hostname               = var.hostname
  password               = var.root_password
  ssh_key_ids            = [hostinger_vps_ssh_key.admin.id]
  post_install_script_id = hostinger_vps_post_install_script.bootstrap.id
}

# Optional: only when the DNS zone is hosted at Hostinger.
resource "hostinger_dns_record" "gateway" {
  count = var.manage_dns_record ? 1 : 0

  zone  = var.dns_zone
  name  = var.dns_record_name
  type  = "A"
  value = hostinger_vps.gateway.ipv4_address
  ttl   = var.dns_ttl
}
