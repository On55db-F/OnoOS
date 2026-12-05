# SPDX-FileCopyrightText: 2026 OnoOS contributors
# SPDX-License-Identifier: LGPL-2.1-or-later

# User-mode system DLLs. Only include/ and dll/ headers are visible here,
# never kernel/include (docs/LICENSING.md, section 3).
add_subdirectory(gs)
add_subdirectory(ntdll)
