// Copyright The OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package wasmplugin

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/debuglog"
	ctypes "github.com/corazawaf/coraza/v3/types"
	"github.com/proxy-wasm/proxy-wasm-go-sdk/proxywasm"
)

const (
	logFormatText = "text"
	logFormatJSON = "json"
)

const (
	// maxJSONLogValue and maxJSONLogMatches are the limits Coraza uses for the text format.
	maxJSONLogValue   = 280
	maxJSONLogMatches = 16
)

// jsonLogger is a debuglog.Logger that writes one JSON object per event. Coraza only hands the fields to a
// debuglog.Printer after it has formatted them as text, so a printer is not enough.
type jsonLogger struct {
	level debuglog.Level
	// fields are the encoded context fields, each one with a leading comma.
	fields []byte
}

var _ debuglog.Logger = jsonLogger{}

func newDebugLogger(format string) debuglog.Logger {
	if format == logFormatJSON {
		return jsonLogger{level: debuglog.LevelInfo}
	}
	return debuglog.DefaultWithPrinterFactory(logPrinterFactory)
}

// WithOutput ignores the output: debug logs are always routed to the proxy logs.
func (l jsonLogger) WithOutput(io.Writer) debuglog.Logger { return l }

func (l jsonLogger) WithLevel(lvl debuglog.Level) debuglog.Logger {
	return jsonLogger{level: lvl, fields: l.fields}
}

func (l jsonLogger) With(fs ...debuglog.ContextField) debuglog.Logger {
	e := &jsonEvent{fields: slices.Clip(l.fields)}
	for _, f := range fs {
		f(e)
	}
	return jsonLogger{level: l.level, fields: e.fields}
}

func (l jsonLogger) Trace() debuglog.Event { return l.event(debuglog.LevelTrace) }
func (l jsonLogger) Debug() debuglog.Event { return l.event(debuglog.LevelDebug) }
func (l jsonLogger) Info() debuglog.Event  { return l.event(debuglog.LevelInfo) }
func (l jsonLogger) Warn() debuglog.Event  { return l.event(debuglog.LevelWarn) }
func (l jsonLogger) Error() debuglog.Event { return l.event(debuglog.LevelError) }

func (l jsonLogger) event(lvl debuglog.Level) debuglog.Event {
	if l.level < lvl {
		return debuglog.Noop().Error()
	}
	// The fields are clipped so that events of the same logger never share spare capacity.
	return &jsonEvent{level: lvl, fields: slices.Clip(l.fields)}
}

type jsonEvent struct {
	level  debuglog.Level
	fields []byte
}

func (e *jsonEvent) Msg(msg string) {
	if msg == "" {
		return
	}

	b := make([]byte, 0, len(msg)+len(e.fields)+48)
	b = append(b, `{"type":"debug","level":"`...)
	b = append(b, strings.ToLower(e.level.String())...)
	b = append(b, `","message":`...)
	b = appendJSONString(b, msg)
	b = append(b, e.fields...)
	b = append(b, '}')

	switch e.level {
	case debuglog.LevelTrace:
		proxywasm.LogTrace(string(b))
	case debuglog.LevelDebug:
		proxywasm.LogDebug(string(b))
	case debuglog.LevelInfo:
		proxywasm.LogInfo(string(b))
	case debuglog.LevelWarn:
		proxywasm.LogWarn(string(b))
	case debuglog.LevelError:
		proxywasm.LogError(string(b))
	}
}

func (e *jsonEvent) key(key string) {
	e.fields = append(e.fields, ',')
	e.fields = appendJSONString(e.fields, key)
	e.fields = append(e.fields, ':')
}

func (e *jsonEvent) Str(key, val string) debuglog.Event {
	e.key(key)
	e.fields = appendJSONString(e.fields, val)
	return e
}

func (e *jsonEvent) Err(err error) debuglog.Event {
	if err == nil {
		return e
	}
	return e.Str("error", err.Error())
}

func (e *jsonEvent) Bool(key string, b bool) debuglog.Event {
	e.key(key)
	e.fields = strconv.AppendBool(e.fields, b)
	return e
}

func (e *jsonEvent) Int(key string, i int) debuglog.Event {
	e.key(key)
	e.fields = strconv.AppendInt(e.fields, int64(i), 10)
	return e
}

func (e *jsonEvent) Uint(key string, i uint) debuglog.Event {
	e.key(key)
	e.fields = strconv.AppendUint(e.fields, uint64(i), 10)
	return e
}

func (e *jsonEvent) Stringer(key string, val fmt.Stringer) debuglog.Event {
	if val == nil {
		e.key(key)
		e.fields = append(e.fields, "null"...)
		return e
	}
	return e.Str(key, val.String())
}

func (e *jsonEvent) IsEnabled() bool { return true }

// appendJSONString appends s as a JSON string. Bytes that are not valid UTF-8 become U+FFFD, which is the only
// case AppendQuote reports as an error.
func appendJSONString(dst []byte, s string) []byte {
	dst, _ = jsontext.AppendQuote(dst, s)
	return dst
}

// ruleMatchLog has the same information as the text format, see ErrorLog of Coraza.
type ruleMatchLog struct {
	Type           string         `json:"type"`
	Message        string         `json:"message"`
	Action         string         `json:"action"`
	Phase          int            `json:"phase"`
	Severity       string         `json:"severity"`
	RuleID         int            `json:"rule_id"`
	File           string         `json:"file"`
	Line           int            `json:"line"`
	Revision       string         `json:"rev"`
	Version        string         `json:"ver"`
	Maturity       int            `json:"maturity"`
	Accuracy       int            `json:"accuracy"`
	Tags           []string       `json:"tags"`
	Data           string         `json:"data"`
	ClientIP       string         `json:"client_ip"`
	ServerIP       string         `json:"server_ip"`
	URI            string         `json:"uri"`
	TxID           string         `json:"tx_id"`
	Matches        []ruleMatchExt `json:"matches,omitempty"`
	MatchesOmitted int            `json:"matches_omitted,omitempty"`
}

// ruleMatchExt is a match after the first one.
type ruleMatchExt struct {
	Message string `json:"message"`
	Data    string `json:"data"`
}

func formatRuleMatchJSON(mr ctypes.MatchedRule) string {
	rule := mr.Rule()
	l := ruleMatchLog{
		Type:     "rule_match",
		Action:   ruleMatchAction(mr),
		Phase:    int(rule.Phase()),
		Severity: rule.Severity().String(),
		RuleID:   rule.ID(),
		File:     rule.File(),
		Line:     rule.Line(),
		Revision: rule.Revision(),
		Version:  rule.Version(),
		Maturity: rule.Maturity(),
		Accuracy: rule.Accuracy(),
		Tags:     rule.Tags(),
		ClientIP: mr.ClientIPAddress(),
		ServerIP: mr.ServerIPAddress(),
		URI:      boundLogValue(mr.URI()),
		TxID:     mr.TransactionID(),
	}
	if l.Tags == nil {
		l.Tags = []string{}
	}

	matches := mr.MatchedDatas()
	for i, md := range matches {
		if l.Message == "" {
			// The first message set in the rule chain is the message of the match.
			l.Message = boundLogValue(md.Message())
		}
		if i == 0 {
			l.Data = boundLogValue(md.Data())
			continue
		}
		if md.Message() == "" && md.Data() == "" {
			continue
		}
		if len(l.Matches) == maxJSONLogMatches {
			l.MatchesOmitted = len(matches) - i
			break
		}
		l.Matches = append(l.Matches, ruleMatchExt{boundLogValue(md.Message()), boundLogValue(md.Data())})
	}

	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	// Keep <, > and & readable, they are common in attacks.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(l); err != nil {
		// Not reachable with these field types, but a rule match must never get lost.
		return mr.ErrorLog()
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// ruleMatchAction returns what the match did to the transaction. Coraza does not expose the action of a matched
// rule, only the text it logs for it, which follows the quoted client address.
func ruleMatchAction(mr ctypes.MatchedRule) string {
	if !mr.Disruptive() {
		return "warning"
	}
	text := strings.TrimPrefix(mr.ErrorLog(), fmt.Sprintf("[client %q] Coraza: ", mr.ClientIPAddress()))
	for _, action := range []string{"allowed", "denied", "dropped", "redirected"} {
		if strings.HasPrefix(text, "Access "+action+" ") {
			return action
		}
	}
	if strings.HasPrefix(text, "Warning. ") {
		return "warning"
	}
	return "custom"
}

func boundLogValue(s string) string {
	return s[:min(len(s), maxJSONLogValue)]
}
