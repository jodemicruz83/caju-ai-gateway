"""Break-glass and bootstrap CLI: python -m guardrails.cli"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from guardrails.tenancy.portal_crypto import hash_password
from guardrails.tenancy.store import tenancy_store


def _resolve_password(args: argparse.Namespace) -> str:
    if args.password is not None:
        return args.password
    if getattr(args, "password_stdin", False):
        return sys.stdin.read().rstrip("\n")
    env_pw = os.environ.get("CAJU_CLI_PASSWORD", "").strip()
    if env_pw:
        return env_pw
    return getpass.getpass("Password: ")


def cmd_create_admin(args: argparse.Namespace) -> None:
    password = _resolve_password(args)
    try:
        user = tenancy_store.create_user(
            email=args.email,
            tenant_id=args.tenant_id,
            role=args.role,
            password_hash=hash_password(password),
            must_change_password=args.must_change_password,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
    print(f"created user {user['id']} ({user['email']}) role={user['role']}")


def cmd_create_tenant(args: argparse.Namespace) -> None:
    if args.id:
        raise SystemExit("use --name only; tenant id is auto-generated via platform API")
    try:
        t = tenancy_store.create_tenant(args.name)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
    print(f"created tenant {t['id']} ({t['name']})")
    key = t.get("tenant_app_key") or (t.get("provisioned") or {}).get("tenant_app_key")
    if isinstance(key, dict) and key.get("api_key"):
        print(f"tenant_app gateway key (shown once): {key['api_key']}")


def cmd_seed_demo_tenants(_args: argparse.Namespace) -> None:
    from guardrails.tenancy.provisioning import seed_demo_tenants

    rows = seed_demo_tenants()
    for tid, name in rows:
        print(f"ensured demo tenant {tid} ({name})")


def cmd_reset_2fa(args: argparse.Namespace) -> None:
    user = tenancy_store.get_user_by_email(args.email)
    if not user:
        print("user not found", file=sys.stderr)
        sys.exit(1)
    tenancy_store.revoke_user_sessions(user["id"])
    tenancy_store.clear_user_totp(user["id"])
    tenancy_store.clear_recovery_codes(user["id"])
    tenancy_store.set_user_mfa_enabled(user["id"], False, enrolled_ms=None)
    print(f"reset 2FA for {user['email']}")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="guardrails.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    p_admin = sub.add_parser("create-admin")
    p_admin.add_argument("--email", required=True)
    p_admin.add_argument(
        "--password",
        help="password on the command line (deprecated: use --password-stdin or CAJU_CLI_PASSWORD)",
    )
    p_admin.add_argument(
        "--password-stdin",
        action="store_true",
        help="read password from standard input",
    )
    p_admin.add_argument("--role", choices=("platform_admin", "tenant_admin"), required=True)
    p_admin.add_argument("--tenant-id", default="default")
    p_admin.add_argument("--must-change-password", action="store_true")
    p_admin.set_defaults(func=cmd_create_admin)

    p_tenant = sub.add_parser("create-tenant")
    p_tenant.add_argument("--id", help="ignored; id is generated")
    p_tenant.add_argument("--name", required=True)
    p_tenant.set_defaults(func=cmd_create_tenant)

    p_seed = sub.add_parser("seed-demo-tenants", help="idempotently ensure the default and acme-demo demo tenants")
    p_seed.set_defaults(func=cmd_seed_demo_tenants)

    p_reset = sub.add_parser("reset-2fa")
    p_reset.add_argument("--email", required=True)
    p_reset.set_defaults(func=cmd_reset_2fa)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()