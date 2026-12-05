# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: GPL-2.0-or-later

# Control-flow guard support for drivers built with -cfguard and /guard:cf.
add_library(onoos_drvguard STATIC drvguard.S)
