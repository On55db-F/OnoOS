# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: LGPL-2.1-or-later

# Stack protector support (/GS cookie and its check) linked into every
# user-mode image: see gs.c and docs/HARDENING.md.
add_library(onoos_gs STATIC gs.c)
target_compile_options(onoos_gs PRIVATE ${ONOOS_USER_FLAGS} -fno-stack-protector)
