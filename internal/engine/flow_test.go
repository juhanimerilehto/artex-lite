package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/tool"
	"github.com/juhanimerilehto/agentic-cyber-framework-lite/internal/recorder"
)

func TestBulkyAsset(t *testing.T) {
	big := make([]byte, bulkyAssetBytes+1)
	res := func(ct string, body []byte) *recorder.Result {
		return &recorder.Result{Header: http.Header{"Content-Type": {ct}}, Body: body}
	}
	cases := []struct {
		path string
		res  *recorder.Result
		want bool
	}{
		{"/main.js", res("application/javascript; charset=UTF-8", big), true},
		{"/bundle", res("text/javascript", big), true},
		{"/main.js.map", res("application/json", big), true},
		{"/styles.css", res("text/css", big), true},
		{"/main.js", res("application/javascript", big[:1000]), false}, // small: shown as usual
		{"/", res("text/html", big), false},                            // pages keep their preview
		{"/api/Products", res("application/json", big), false},
	}
	for _, c := range cases {
		if got := bulkyAsset(c.path, c.res); got != c.want {
			t.Errorf("bulkyAsset(%s, %s) = %v", c.path, c.res.Header.Get("Content-Type"), got)
		}
	}
}

func TestCapNoteWarnsTwiceThenStops(t *testing.T) {
	m := &meter{cap: 1000}
	var notes []string
	for call := 1; call <= 10; call++ {
		m.used, m.calls = call*100, call
		if n := m.capNote(); n != "" {
			notes = append(notes, n)
			if len(notes) == 1 && call != 7 || len(notes) == 2 && call != 9 {
				t.Fatalf("notice %d at call %d", len(notes), call)
			}
		}
	}
	if len(notes) != 2 || !strings.Contains(notes[0], "wrapping up") || !strings.Contains(notes[1], "Finish now") {
		t.Fatalf("notes = %q", notes)
	}
	if (&meter{}).capNote() != "" || (&meter{cap: 100}).capNote() != "" {
		t.Fatal("no cap or no calls yet: no notice")
	}
}

func TestBudgetedAddsHostMessage(t *testing.T) {
	inner := tool.Build(tool.Spec{Name: "noop", Description: "d", Schema: obj(map[string]any{}),
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			return tool.Text("ok"), nil
		}})
	m := &meter{cap: 1000, used: 900, calls: 9}
	res, err := budgeted{CoreTool: inner, m: m}.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || res.Flatten() != "ok" {
		t.Fatalf("inner result changed: %q %v", res.Flatten(), err)
	}
	if len(res.Extra) != 1 || !strings.Contains(res.Extra[0].Text(), "Task budget") {
		t.Fatalf("Extra = %+v", res.Extra)
	}
	if strings.Contains(res.Flatten(), "Task budget") {
		t.Fatal("the notice must not be mixed into the tool's own output")
	}
}
