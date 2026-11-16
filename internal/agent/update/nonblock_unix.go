// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

//go:build unix

package update

import "syscall"

// Opening a FIFO planted in the update directory must not hang the installer.
const oNonblock = syscall.O_NONBLOCK
