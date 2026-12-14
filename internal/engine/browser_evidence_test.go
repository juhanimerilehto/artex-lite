package engine

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juhanimerilehto/artex-lite/internal/browser"
	"github.com/juhanimerilehto/artex-lite/internal/doctor"
	"github.com/juhanimerilehto/artex-lite/internal/recorder"
	"github.com/juhanimerilehto/artex-lite/internal/scope"
	"github.com/juhanimerilehto/artex-lite/internal/store"
)

// A page script can fetch blob: or data: URLs holding any text it likes. Such
// responses must not be recorded, or the page could plant quotable evidence.
func TestBrowserRecordsOnlyNetworkResponses(t *testing.T) {
	if testing.Short() {
		t.Skip("needs a browser")
	}
	exe := doctor.FindBrowser()
	if exe == "" {
		t.Skip("no browser")
	}
	inside := listenOn(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `<html><body>page<script>
fetch("data:text/plain,FORGED-DATA-EVIDENCE");
fetch(URL.createObjectURL(new Blob(["FORGED-BLOB-EVIDENCE"])));
</script></body></html>`)
	}))
	ctx := context.Background()
	dir := t.TempDir()
	st, _ := store.Open(ctx, filepath.Join(dir, "ws.db"))
	defer st.Close()
	include := []string{"127.0.0.1/32"}
	eng, _ := st.CreateEngagement(ctx, "probe", store.ModeLab, "", include, nil)
	gate, _ := scope.New(scope.Spec{Mode: scope.ModeLab, Include: include}, nil)
	blobs := recorder.NewBlobs(filepath.Join(dir, "blobs"))
	br := browser.New(eng, gate, blobs, browser.Options{ExecPath: exe, ProfileDir: filepath.Join(dir, "profile"), Headless: true})
	defer br.Close()
	if _, err := br.Navigate(ctx, inside.URL+"/"); err != nil {
		t.Fatal(err)
	}
	recorded := 0
	for id := int64(1); id < 20; id++ {
		x, err := eng.Exchange(ctx, id)
		if err != nil {
			break
		}
		recorded++
		if !strings.HasPrefix(x.URL, "http://") && !strings.HasPrefix(x.URL, "https://") {
			t.Errorf("exchange %d records a non-network URL: %s", id, x.URL)
		}
	}
	if recorded == 0 {
		t.Fatal("the page itself was not recorded")
	}
}
