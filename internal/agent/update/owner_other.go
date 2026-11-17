// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

//go:build !unix

package update

import "errors"

func checkRootOwned(string) error { return errors.New("release keys files are only supported on unix") }
