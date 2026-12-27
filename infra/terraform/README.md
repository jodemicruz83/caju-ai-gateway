# Terraform: Caju AI Gateway on a VPS

This directory provisions a generic Ubuntu LTS VPS for Caju AI Gateway with the official [hostinger/hostinger](https://registry.terraform.io/providers/hostinger/hostinger/latest) provider, pinned to version 0.1.23, and bootstraps the stack with Docker Compose behind an automatic HTTPS reverse proxy (Caddy + Let's Encrypt).

It contains no environment-specific values. Every host, domain, key, and secret is supplied through variables.

## What the provider supports

Verified against the provider documentation and source for version 0.1.23:

| Item | Purpose |
|------|---------|
| hostinger_vps | Creates the VPS (plan, data_center_id, template_id, optional hostname, password, ssh_key_ids, post_install_script_id). Exposes ipv4_address, ipv6_address, status. |
| hostinger_vps_ssh_key | Registers an SSH public key (name, key). |
| hostinger_vps_post_install_script | Stores a shell script (name, content, must start with a shebang) run after provisioning. |
| hostinger_dns_record | Optional DNS record (zone, name, type, value, ttl). |
| hostinger_vps_plans, hostinger_vps_data_centers, hostinger_vps_templates | Data sources to look up plan, data center, and OS template IDs. |

The provider has **no firewall resource** and no cloud-init / user-data attribute. Network filtering is therefore done on the host by the post-install script (UFW, plus a DOCKER-USER iptables chain), and the bootstrap is a shell script (templates/bootstrap.sh.tftpl) instead of cloud-init.

## Architecture

~~~
Internet
  |  22/tcp  (only from ssh_allowed_cidrs)
  |  80/tcp, 443/tcp+udp
  v
UFW + DOCKER-USER chain
  |
  v
Caddy (Let's Encrypt for domain_name)  --reverse_proxy-->  web (nginx, 8080, internal only)
                                                              |-- /api, /v1 --> api (8765, loopback only)
portkey (8787, loopback only)
~~~

- api (8765) and portkey (8787) are already bound to 127.0.0.1 in the root docker-compose.yml.
- The generated docker-compose.prod.yml rebinds web from 8088 to 127.0.0.1:8088 (Compose !override) and adds Caddy, which is the only container publishing public ports.
- Because Docker-published ports bypass UFW, the bootstrap also installs a DOCKER-USER chain that drops forwarded traffic to containers except loopback, established connections, and ports 80/443.
- SSH password login is disabled; only the registered SSH key works.

## Prerequisites

- Terraform >= 1.6 or OpenTofu >= 1.6.
- A Hostinger API token.
- An SSH key pair.
- A DNS name for the gateway. Create the A record yourself, or set manage_dns_record = true if the zone is hosted at Hostinger. Let's Encrypt needs the name to resolve to the VPS before certificates can be issued.

To look up plan, data center, and Ubuntu LTS template IDs, query the provider data sources hostinger_vps_plans, hostinger_vps_data_centers, and hostinger_vps_templates (declare them temporarily in a scratch configuration), or use the Hostinger API or control panel.

## Variables

| Variable | Required | Description |
|----------|----------|-------------|
| hostinger_api_token | yes (or HOSTINGER_API_TOKEN) | API token, sensitive. |
| plan | yes | VPS plan identifier. |
| data_center_id | yes | Data center ID. |
| template_id | yes | Ubuntu LTS template ID. |
| hostname | yes | VPS hostname (FQDN). |
| root_password | no | Sensitive. Null lets the provider generate one. |
| ssh_public_key, ssh_key_name | key yes | SSH public key and its label. |
| ssh_allowed_cidrs | yes | CIDRs allowed to reach port 22. |
| domain_name, acme_email | yes | HTTPS domain and Let's Encrypt contact. |
| repository_url, repository_ref | no | Repository and branch/tag cloned to /opt/caju-ai-gateway. The default repository_url is a placeholder (https://github.com/example/caju-ai-gateway.git); set it to this repository's public Git URL. |
| guardrails_encrypt_key, caju_key_pepper, caju_totp_encryption_key, caju_bootstrap_admin_key | no | Sensitive. Null generates a random value on first boot. |
| manage_dns_record, dns_zone, dns_record_name, dns_ttl | no | Optional Hostinger DNS A record. |

## Usage

~~~bash
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars
# edit terraform.tfvars; keep secrets out of git
export HOSTINGER_API_TOKEN="YOUR_API_TOKEN"

terraform init
terraform fmt -check -recursive
terraform validate
terraform plan
terraform apply
~~~

Then open https://gateway.example.com (your domain_name). Bootstrap progress is logged on the VPS in /var/log/caju-ai-gateway-bootstrap.log.

Create the first platform admin:

~~~bash
ssh root@<public_ipv4>
cd /opt/caju-ai-gateway
docker compose exec -T api python -m guardrails.cli create-admin --email admin@example.com --role platform_admin --password-stdin
~~~

## Secrets and state

- .env is written with mode 0600 on the VPS. Secrets left null are generated on the server with openssl rand -hex 32 and never enter Terraform state.
- Secrets passed through variables, and the rendered post-install script, are stored in Terraform state and in the provider's stored script. Keep state private and encrypted, or leave the secret variables null.
- Never commit terraform.tfvars, *.tfstate*, or .terraform/.

## Updating

The post-install script runs at provisioning time. To redeploy a new ref on an existing VPS:

~~~bash
ssh root@<public_ipv4>
cd /opt/caju-ai-gateway
git fetch --depth 1 origin <ref> && git checkout --detach FETCH_HEAD
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
~~~

Changing template_id recreates (reinstalls) the VPS.

## Rollback and destroy

- Application rollback: check out the previous tag or commit as shown above and rebuild.
- Infrastructure rollback: revert the Terraform change and run terraform apply.
- Destroy: terraform destroy. For hostinger_vps, destroy cancels the VPS subscription through the provider API; back up the /opt/caju-ai-gateway data volumes first.
