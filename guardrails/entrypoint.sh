#!/bin/sh
# Checks the pinned pt spaCy model; on-prem images download it from the official release.
set -e
[ -f /etc/profile.d/caju-model.sh ] && . /etc/profile.d/caju-model.sh
python -m guardrails.models_setup
exec "$@"
