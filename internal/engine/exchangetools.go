package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Autumn-27/norma/tool"

	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/recorder"
)

// Limits for looking inside recorded exchanges, so a large response (a 1 MB
// JavaScript bundle) is searched and paged instead of re-downloaded or sliced.
const (
	maxReadChunk    = 8000
	defaultContext  = 120
	maxContext      = 600
	defaultMatches  = 20
	maxMatches      = 60
	maxSearchOutput = 9000
)

// exchangeText is the stored response of an exchange as the quote check sees
// it: status line, headers, blank line, body (or "exit status" + output).
func (r *run) exchangeText(ctx context.Context, id int64) (string, error) {
	x, err := r.eng.Exchange(ctx, id)
	if err != nil {
		return "", err
	}
	body, err := r.blobs.Get(x.RespBodySHA)
	if err != nil {
		return "", err
	}
	return recorder.ResponseText(x, body), nil
}

func (r *run) searchExchangeTool(nodeID int64) tool.CoreTool {
	type in struct {
		ExchangeID int64  `json:"exchange_id"`
		Pattern    string `json:"pattern"`
		Context    int    `json:"context"`
		MaxMatches int    `json:"max_matches"`
	}
	t := tool.Build(tool.Spec{
		Name: "search_exchange",
		Description: "Search a recorded response (headers and body) with a regular expression and get each match with surrounding text and its offset. " +
			"Use this to look inside large responses such as JavaScript bundles instead of downloading or slicing them. In results, \\n stands for a line break. Sends nothing to the target.",
		Schema: obj(map[string]any{
			"exchange_id": map[string]any{"type": "integer"},
			"pattern":     str(`RE2 regular expression, e.g. "/(api|rest)/[A-Za-z0-9_/]+" or "(?i)password"`),
			"context":     map[string]any{"type": "integer", "minimum": 0, "maximum": maxContext, "description": "characters shown on each side (default 120)"},
			"max_matches": map[string]any{"type": "integer", "minimum": 1, "maximum": maxMatches},
		}, "exchange_id", "pattern"),
		Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			v, err := decode[in](input)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			re, err := regexp.Compile(v.Pattern)
			if err != nil {
				return tool.Errorf("bad pattern: " + err.Error()), nil
			}
			text, err := r.exchangeText(ctx, v.ExchangeID)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			ctxN := v.Context
			if ctxN <= 0 {
				ctxN = defaultContext
			}
			ctxN = min(ctxN, maxContext)
			limit := v.MaxMatches
			if limit <= 0 {
				limit = defaultMatches
			}
			limit = min(limit, maxMatches)
			all := re.FindAllStringIndex(text, -1)
			var b strings.Builder
			fmt.Fprintf(&b, "exchange %d: %d bytes, %d matches", v.ExchangeID, len(text), len(all))
			if len(all) > limit {
				fmt.Fprintf(&b, " (showing the first %d)", limit)
			}
			b.WriteString("\n")
			for i, m := range all {
				if i >= limit || b.Len() > maxSearchOutput {
					fmt.Fprintf(&b, "[output limit reached after %d matches; narrow the pattern or use read_exchange]\n", i)
					break
				}
				start, end := max(0, m[0]-ctxN), min(len(text), m[1]+ctxN)
				fmt.Fprintf(&b, "\n@%d: %s\n", m[0], oneLineRaw(text[start:end]))
			}
			return tool.Text(b.String()), nil
		},
	})
	return r.guard.Wrap(t, nodeID, internal("search_exchange"))
}

func (r *run) readExchangeTool(nodeID int64) tool.CoreTool {
	type in struct {
		ExchangeID int64 `json:"exchange_id"`
		Offset     int   `json:"offset"`
		Length     int   `json:"length"`
	}
	t := tool.Build(tool.Spec{
		Name:        "read_exchange",
		Description: fmt.Sprintf("Read part of a recorded response (headers and body) from a byte offset, up to %d bytes. Sends nothing to the target.", maxReadChunk),
		Schema: obj(map[string]any{
			"exchange_id": map[string]any{"type": "integer"},
			"offset":      map[string]any{"type": "integer", "minimum": 0},
			"length":      map[string]any{"type": "integer", "minimum": 1, "maximum": maxReadChunk},
		}, "exchange_id"),
		Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			v, err := decode[in](input)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			text, err := r.exchangeText(ctx, v.ExchangeID)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			if v.Offset >= len(text) {
				return tool.Errorf(fmt.Sprintf("offset %d is past the end (%d bytes)", v.Offset, len(text))), nil
			}
			n := v.Length
			if n <= 0 || n > maxReadChunk {
				n = maxReadChunk
			}
			end := min(len(text), v.Offset+n)
			return tool.Text(fmt.Sprintf("exchange %d, bytes %d-%d of %d:\n%s", v.ExchangeID, v.Offset, end, len(text), text[v.Offset:end])), nil
		},
	})
	return r.guard.Wrap(t, nodeID, internal("read_exchange"))
}

// oneLineRaw shows control characters visibly so a match reads on one line,
// while keeping the text exact enough to quote.
func oneLineRaw(s string) string {
	return strings.NewReplacer("\r", `\r`, "\n", `\n`, "\t", `\t`).Replace(s)
}
