output "vps_id" {
  description = "Hostinger VPS ID."
  value       = hostinger_vps.gateway.id
}

output "public_ipv4" {
  description = "Public IPv4 address of the VPS."
  value       = hostinger_vps.gateway.ipv4_address
}

output "public_ipv6" {
  description = "Public IPv6 address of the VPS, if assigned."
  value       = hostinger_vps.gateway.ipv6_address
}

output "gateway_url" {
  description = "HTTPS URL of the portal and gateway."
  value       = "https://${var.domain_name}"
}

output "ssh_command" {
  description = "SSH command for the VPS (key-based login as root)."
  value       = "ssh root@${hostinger_vps.gateway.ipv4_address}"
}

output "dns_record" {
  description = "DNS A record created at Hostinger, or null when manage_dns_record is false."
  value       = var.manage_dns_record ? "${var.dns_record_name}.${var.dns_zone} -> ${hostinger_vps.gateway.ipv4_address}" : null
}
