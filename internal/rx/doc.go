// Copyright The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// Package rx is the @rx operator on RE2. It is many times faster than the regexp package of Go,
// mostly with request bodies.
//
// It is a copy of the @rx files of github.com/corazawaf/coraza-wasilibs v0.4.0, which give the same
// results as the @rx of Coraza v3.9.0. That module is not used directly because it links wazero,
// whose file system calls do not match the ones that Envoy provides, so the filter does not load.
package rx
