// Copyright The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package wasmplugin

import (
	"slices"
	"strconv"
	"strings"
	"unicode"

	ctypes "github.com/corazawaf/coraza/v3/types"
	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm"
)

// Properties with the result of a request. Envoy stores them in its filter state with a "wasm." prefix, where the
// format of the access log can read them: %FILTER_STATE(wasm.coraza_action:PLAIN)%.
const (
	propertyAction  = "coraza_action"
	propertyRuleIDs = "coraza_rule_ids"
	propertyMessage = "coraza_message"
	propertyTxID    = "coraza_tx_id"
)

// setAccessLogProperties publishes what the WAF did to the request. Nothing is set when no rule matched. It must run
// after the logging phase, which can still match rules, and before the transaction is closed.
func (ctx *httpContext) setAccessLogProperties() {
	summary := summarizeMatches(ctx.tx.MatchedRules(), ctx.tx.Interruption())
	if len(summary.ruleIDs) == 0 {
		return
	}

	for _, p := range [][2]string{
		{propertyAction, summary.action},
		{propertyRuleIDs, strings.Join(summary.ruleIDs, ",")},
		{propertyMessage, summary.message},
		{propertyTxID, ctx.tx.ID()},
	} {
		if p[1] == "" {
			continue
		}
		if err := proxywasm.SetProperty([]string{p[0]}, []byte(p[1])); err != nil {
			ctx.logger.Debug().Err(err).Str("property", p[0]).Msg("Failed to set property for the access log")
		}
	}
}

type matchSummary struct {
	action  string
	ruleIDs []string
	// message is the message of the first rule with the strongest action.
	message string
}

// summarizeMatches covers the rules that are logged, and the rule that interrupted the request even if it is not.
func summarizeMatches(matches []ctypes.MatchedRule, interruption *ctypes.Interruption) matchSummary {
	var s matchSummary
	for _, mr := range matches {
		id := mr.Rule().ID()
		logged := true
		if l, ok := mr.(interface{ Log() bool }); ok {
			logged = l.Log()
		}
		if id == 0 || (!logged && (interruption == nil || interruption.RuleID != id)) {
			continue
		}

		// Multiphase evaluation can match a rule more than once.
		if sid := strconv.Itoa(id); !slices.Contains(s.ruleIDs, sid) {
			s.ruleIDs = append(s.ruleIDs, sid)
		}

		action := ruleMatchAction(mr)
		switch before, now := actionStrength(s.action), actionStrength(action); {
		case now > before:
			s.action, s.message = action, accessLogMessage(mr.Message())
		case now == before && s.message == "":
			s.message = accessLogMessage(mr.Message())
		}
	}
	return s
}

func actionStrength(action string) int {
	switch action {
	case "denied", "dropped", "redirected":
		return 4
	case "allowed":
		return 3
	case "custom":
		return 2
	case "warning":
		return 1
	default:
		return 0
	}
}

// accessLogMessage makes the message safe for access logs in a text format: it can have data of the request, and Envoy
// does not escape it there.
func accessLogMessage(msg string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(boundLogValue(msg), "\uFFFD"))
}
