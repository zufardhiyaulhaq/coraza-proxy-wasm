// Copyright The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package wasmplugin

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/proxytest"
	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm/types"
	"github.com/stretchr/testify/require"
)

func TestAccessLogProperties(t *testing.T) {
	detect := `SecRule REQUEST_HEADERS:X-Test "@rx attack" "id:10,phase:1,log,pass,msg:'Found %{MATCHED_VAR}'"`
	tests := []struct {
		name       string
		directives []string
		expected   map[string]string
	}{
		{
			name:       "no match",
			directives: []string{"SecRuleEngine On", `SecRule REQUEST_HEADERS:X-Test "@rx other" "id:10,phase:1,log,deny"`},
		},
		{
			name:       "match without log",
			directives: []string{"SecRuleEngine On", `SecAction "id:10,phase:1,nolog,pass"`},
		},
		{
			name:       "engine off",
			directives: []string{"SecRuleEngine Off", detect},
		},
		{
			name:       "only detected",
			directives: []string{"SecRuleEngine On", detect, `SecAction "id:11,phase:1,nolog,pass"`},
			expected:   map[string]string{propertyAction: "warning", propertyRuleIDs: "10", propertyMessage: "Found attack \uFFFD \"x\""},
		},
		{
			name: "the strongest action wins over later matches",
			directives: []string{
				"SecRuleEngine On", detect, `SecAction "id:11,phase:1,log,deny,msg:'Blocked'"`, `SecAction "id:12,phase:5,log,pass,msg:'Report'"`,
			},
			expected: map[string]string{propertyAction: "denied", propertyRuleIDs: "10,11,12", propertyMessage: "Blocked"},
		},
		{
			name:       "a rule that blocks without log",
			directives: []string{"SecRuleEngine On", `SecAction "id:11,phase:1,nolog,deny"`},
			expected:   map[string]string{propertyAction: "denied", propertyRuleIDs: "11"},
		},
		{
			name:       "detection only",
			directives: []string{"SecRuleEngine DetectionOnly", `SecAction "id:11,phase:1,log,deny,msg:'Blocked'"`},
			expected:   map[string]string{propertyAction: "warning", propertyRuleIDs: "11", propertyMessage: "Blocked"},
		},
		{
			name:       "long message",
			directives: []string{"SecRuleEngine On", `SecAction "id:11,phase:1,log,pass,msg:'` + strings.Repeat("a", 400) + `'"`},
			expected:   map[string]string{propertyAction: "warning", propertyRuleIDs: "11", propertyMessage: strings.Repeat("a", 280)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conf, err := json.Marshal(map[string]any{
				"directives_map":     map[string][]string{"default": tt.directives},
				"default_directives": "default",
			})
			require.NoError(t, err)

			host, reset := proxytest.NewHostEmulator(proxytest.NewEmulatorOption().WithVMContext(NewVMContext()).WithPluginConfiguration(conf))
			defer reset()
			require.Equal(t, types.OnPluginStartStatusOK, host.StartPlugin())

			id := host.InitializeHttpContext()
			host.CallOnRequestHeaders(id, [][2]string{
				{":path", "/"},
				{":method", "GET"},
				{":authority", "localhost"},
				{"X-Test", "attack\n\xff\t\"x\""},
			}, true)
			host.CompleteHttpContext(id)

			for _, property := range []string{propertyAction, propertyRuleIDs, propertyMessage} {
				value, err := host.GetProperty([]string{property})
				if expected, ok := tt.expected[property]; ok {
					require.NoError(t, err, property)
					require.Equal(t, expected, string(value), property)
				} else {
					require.ErrorIs(t, err, types.ErrorStatusNotFound, property)
				}
			}

			txID, err := host.GetProperty([]string{propertyTxID})
			if tt.expected == nil {
				require.ErrorIs(t, err, types.ErrorStatusNotFound)
			} else {
				require.NoError(t, err)
				require.NotEmpty(t, txID)
			}
		})
	}
}
