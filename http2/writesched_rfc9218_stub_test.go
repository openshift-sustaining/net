// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Stub for RFC 9218 priority scheduler (not available in v0.43.0).
// This allows tests that use newPriorityWriteSchedulerRFC9218 to compile,
// but they will use the RFC 7540 priority scheduler instead.

package http2

// newPriorityWriteSchedulerRFC9218 creates a priority write scheduler.
// In v0.43.0, RFC 9218 priority scheduling is not available, so this
// falls back to the standard RFC 7540 priority scheduler.
func newPriorityWriteSchedulerRFC9218() WriteScheduler {
	// Fall back to RFC 7540 priority scheduler for v0.43.0
	return NewPriorityWriteScheduler(nil)
}

// newPriorityWriteSchedulerRFC7540 creates an RFC 7540 priority scheduler.
// In v0.43.0, this is the same as the standard priority scheduler.
func newPriorityWriteSchedulerRFC7540(_ any) WriteScheduler {
	return NewPriorityWriteScheduler(nil)
}

// SettingNoRFC7540Priorities is a setting to disable RFC 7540 priorities.
// This is not supported in v0.43.0, defined as a constant for test compatibility.
const SettingNoRFC7540Priorities SettingID = 0x9
