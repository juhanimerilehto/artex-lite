package engine

import (
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestMeterNormalizesCacheReads(t *testing.T) {
	var got []llm.Usage
	m := &meter{cacheSeparate: true, onCall: func(u llm.Usage) { got = append(got, u) }}
	m.record(llm.Usage{InputTokens: 100, OutputTokens: 10, CacheReadTokens: 900}, "end_turn")
	if len(got) != 1 || got[0].InputTokens != 1000 || got[0].CacheReadTokens != 900 || m.used != 1010 {
		t.Fatalf("anthropic-style usage = %+v, used %d; want input 1000 (cache counted), used 1010", got, m.used)
	}
	o := &meter{onCall: func(u llm.Usage) { got = append(got, u) }}
	o.record(llm.Usage{InputTokens: 1000, OutputTokens: 10, CacheReadTokens: 900}, "end_turn")
	if got[1].InputTokens != 1000 || o.used != 1010 {
		t.Fatalf("openai-style usage = %+v, used %d; input already includes the cache", got[1], o.used)
	}
	o.record(llm.Usage{}, "") // no usage reported: nothing stored
	if len(got) != 2 {
		t.Fatal("an empty usage must not be stored")
	}
}
