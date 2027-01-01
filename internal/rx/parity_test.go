// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package rx

import (
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// TestParity covers operator behaviour that Coraza's engine profiles do not.
func TestParity(t *testing.T) {
	tests := []struct {
		name    string
		factory func(plugintypes.OperatorOptions) (plugintypes.Operator, error)
		arg     string
		input   string
		want    bool
		capture string // value of the last captured group
	}{
		{"rx counts bytes", newRX, `^RIFF(.{4})WEBP`, "RIFF\xc2\xa8\x00\x00WEBP", true, "\xc2\xa8\x00\x00"},
		{"rx too short either way", newRX, `^.{4}$`, "€", false, ""},
		{"rx dot matches an invalid byte", newRX, `^é(.*)z$`, "é\xffyz", true, "\xffy"},
		{"rx negated class matches an invalid byte", newRX, `^é([^b]+)c$`, "éa\xffc", true, "a\xff"},
		{"rx capture after an invalid byte", newRX, `\d+.*(b€+)`, "1\xff\xe2\x82b€", true, "b€"},
		{"rx truncated sequence at the end", newRX, `^é(.*)$`, "é\xc3", true, "\xc3"},
		{"rx invalid byte does not match a letter", newRX, `^é[a-z]$`, "é\xff", false, ""},
		{"rx byte alternatives with a common first byte", newRX, `(\xe2\x80\x98|\xe2\x80\x99)s`, "it’s", true, "’"},
		{"rx byte escape next to a class with \\S", newRX, `\xac\xed([\s\S]*)`, "\xac\xeda \xff", true, "a \xff"},
		{"rx folds ASCII letters only", newRX, `(?i)^kill$`, "\u212aill", false, ""},
		{"rx folds ASCII letters", newRX, `(?i)^(kill)$`, "KiLL", true, "KiLL"},
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op, err := tt.factory(plugintypes.OperatorOptions{Arguments: tt.arg})
			if err != nil {
				t.Fatal(err)
			}
			if got := op.Evaluate(waf.NewTransaction().(plugintypes.TransactionState), tt.input); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			tx := &captureTx{TransactionState: waf.NewTransaction().(plugintypes.TransactionState)}
			if got := op.Evaluate(tx, tt.input); got != tt.want {
				t.Fatalf("capturing: got %v, want %v", got, tt.want)
			}
			if tt.capture != "" && tx.last != tt.capture {
				t.Errorf("captured %q, want %q", tx.last, tt.capture)
			}
		})
	}
}

// captureTx is a transaction with capture on that records the last captured value.
type captureTx struct {
	plugintypes.TransactionState
	last string
}

func (*captureTx) Capturing() bool { return true }

func (c *captureTx) CaptureField(_ int, value string) { c.last = value }
