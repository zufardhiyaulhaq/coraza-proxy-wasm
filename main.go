// Copyright The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm"

	"github.com/corazawaf/coraza-proxy-wasm/internal/auditlog"
	"github.com/corazawaf/coraza-proxy-wasm/wasmplugin"
)

// The plugin is built as a WASI reactor (-buildmode=c-shared): the host calls _initialize, which runs
// the init functions, and main is never executed. All the setup must therefore happen in init.
func init() {
	auditlog.RegisterProxyWasmSerialWriter()
	proxywasm.SetVMContext(wasmplugin.NewVMContext())
}

func main() {}
