package ping

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"
)

func TestConcurrentShutdownPing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := &Handler{TerminatingStatusCode: http.StatusTooManyRequests}
	h.WithContext(ctx)
	ping := func() int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/ping", nil))
		return w.Code
	}
	if got := ping(); got != http.StatusOK {
		t.Fatalf("before shutdown: %d", got)
	}
	cancel()
	end := time.Now().Add(time.Second)
	for ping() == http.StatusOK {
		if time.Now().After(end) {
			t.Fatal("still ready after shutdown")
		}
		runtime.Gosched()
	}
	if got := ping(); got != h.TerminatingStatusCode {
		t.Fatalf("shutdown status: %d", got)
	}
}
