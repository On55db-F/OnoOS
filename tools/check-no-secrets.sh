#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Fails if a signing secret key is tracked in git. onosign secret keys
# (and PEM private keys) belong outside the source tree: CI generates a
# throw-away test key in build/, official keys stay offline.

set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
if git grep -nIE 'onosign-ed25519-secret-v1 [0-9a-fA-F]{64}|-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----' -- . ; then
    echo "check-no-secrets: a private key is tracked in git; remove it and rotate the key" >&2
    exit 1
fi
if git ls-files | grep -Ei '\.(key|pem|pfx|p12)$'; then
    echo "check-no-secrets: key files must not be tracked" >&2
    exit 1
fi
echo "check-no-secrets: no private key in the repository"
