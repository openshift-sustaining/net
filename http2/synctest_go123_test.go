// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Go 1.23 compatibility wrappers for synctest functionality.

package http2

import (
	"testing"
)

// synctestTest runs a test function.
// For Go 1.23, this simply calls the test function directly without synctest coordination.
func synctestTest(t *testing.T, f func(t testing.TB)) {
	t.Helper()
	f(t)
}

// synctestSubtest runs a named subtest.
// For Go 1.23, this uses standard t.Run.
func synctestSubtest(t *testing.T, name string, f func(t testing.TB)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		f(t)
	})
}
