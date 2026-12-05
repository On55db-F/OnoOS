#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Checks that every tracked source file carries the SPDX licence required by
# its directory (docs/LICENSING.md, section 2), and that nothing in dll/
# includes a kernel-internal header. Files without a comment syntax (*.md,
# images, ...) are covered by REUSE.toml and checked by `reuse lint`.

set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

status=0
fail() { echo "check-licences: $*" >&2; status=1; }

expected_licence() {
    case "$1" in
        dll/*|include/*|lib/*) echo "LGPL-2.1-or-later" ;;
        third_party/*)   echo "" ;;               # own licence, see LICENSING.md
        docs/*|*.md)     echo "CC-BY-SA-4.0" ;;
        *)               echo "GPL-2.0-or-later" ;;
    esac
}

while IFS= read -r -d '' file; do
    case "$file" in
        *.c|*.h|*.S|*.s|*.asm|*.def|*.in|*.cmake|CMakeLists.txt|*/CMakeLists.txt|*.sh|*.py|*.yml|*.yaml|*Dockerfile) ;;
        *) continue ;;
    esac
    want="$(expected_licence "$file")"
    [ -z "$want" ] && continue
    # REUSE-IgnoreStart
    got="$(grep -m1 -o 'SPDX-License-Identifier: [A-Za-z0-9.+-]*' "$file" | sed 's/.*: //' || true)"
    # REUSE-IgnoreEnd
    if [ -z "$got" ]; then
        fail "$file: missing SPDX-License-Identifier (expected $want)"
    elif [ "$got" != "$want" ]; then
        fail "$file: licence $got, but files in this directory must be $want"
    fi
    if [[ "$file" == dll/* || "$file" == lib/* ]]; then
        if grep -Eq '#\s*include\s*[<"](\.\./)*kernel/' "$file"; then
            fail "$file: DLL and lib/ code must not include kernel-internal headers"
        fi
        # <onoos/x.h> resolves to kernel/include/onoos/x.h when x.h is kernel-internal.
        while IFS= read -r hdr; do
            [ -f "kernel/include/onoos/$hdr" ] && fail "$file: includes kernel-internal header <onoos/$hdr>"
        done < <(grep -Eo '#\s*include\s*[<"]onoos/[A-Za-z0-9_.]+' "$file" | sed 's|.*onoos/||' || true)
    fi
done < <(git ls-files -z --cached --others --exclude-standard)

[ "$status" -eq 0 ] && echo "check-licences: all files carry the licence of their directory"
exit "$status"
