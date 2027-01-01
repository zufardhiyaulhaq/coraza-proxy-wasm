// Copyright The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/proxytest"
	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/types"
	"github.com/stretchr/testify/require"
)

// The host calls every callback of a stream also when no WAF matches its authority, and gRPC responses always end with
// trailers.
func TestStreamWithoutWAF(t *testing.T) {
	conf := `{"directives_map": {"rs1": ["SecRuleEngine On"]}, "per_authority_directives": {"foo.example.com": "rs1"}}`

	tests := []struct {
		name    string
		reqHdrs [][2]string
	}{
		{
			name:    "no WAF for the authority",
			reqHdrs: [][2]string{{":path", "/"}, {":method", "POST"}, {":authority", "bar.example.com"}},
		},
		{
			name:    "no authority",
			reqHdrs: [][2]string{{":path", "/"}, {":method", "POST"}},
		},
	}

	vmTest(t, func(t *testing.T, vm types.VMContext) {
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				host, reset := proxytest.NewHostEmulator(proxytest.
					NewEmulatorOption().
					WithVMContext(vm).
					WithPluginConfiguration([]byte(conf)))
				defer reset()

				require.Equal(t, types.OnPluginStartStatusOK, host.StartPlugin())

				id := host.InitializeHttpContext()
				body := []byte("\x00\x00\x00\x00\x02\x08\x01")
				require.Equal(t, types.ActionContinue, host.CallOnRequestHeaders(id, tt.reqHdrs, false))
				require.Equal(t, types.ActionContinue, host.CallOnRequestBody(id, body, false))
				require.Equal(t, types.ActionContinue, host.CallOnRequestTrailers(id, [][2]string{{"x-trailer", "1"}}))
				require.Equal(t, types.ActionContinue, host.CallOnResponseHeaders(id, [][2]string{{":status", "200"}, {"content-type", "application/grpc"}}, false))
				require.Equal(t, types.ActionContinue, host.CallOnResponseBody(id, body, false))
				require.Equal(t, types.ActionContinue, host.CallOnResponseTrailers(id, [][2]string{{"grpc-status", "0"}}))
				host.CompleteHttpContext(id)

				require.Nil(t, host.GetSentLocalResponse(id))
			})
		}
	})
}
