package oidcserver

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/dector/firtka/internal/users"
)

const historyPageSize = 25

func (l *loginServer) recordLogin(ctx context.Context, username string, target client, succeeded bool) {
	// A browser disconnect should not discard an already decided login outcome.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := l.users.RecordLogin(ctx, users.LoginEvent{
		Time: time.Now(), Username: username, ClientID: target.id, ServiceName: target.name, Succeeded: succeeded,
	}); err != nil {
		log.Printf("Could not record login history: %v", err)
	}
}

type historyPageData struct {
	Events       []users.LoginEvent
	Newer, Older int64
	HasCursor    bool
}

func (l *loginServer) listLoginHistory(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	newer := query.Has("after")
	var cursor int64
	if newer || query.Has("before") {
		key := "before"
		if newer {
			key = "after"
		}
		var err error
		cursor, err = strconv.ParseInt(query.Get(key), 10, 64)
		if err != nil || cursor < 1 || (newer && query.Has("before")) {
			http.Error(w, "Invalid history page.", http.StatusBadRequest)
			return
		}
	}
	events, more, err := l.users.LoginHistory(r.Context(), cursor, newer, historyPageSize)
	if err != nil {
		http.Error(w, "Could not load login history.", http.StatusInternalServerError)
		return
	}
	page := historyPageData{Events: events, HasCursor: cursor != 0}
	if len(events) > 0 {
		if (newer && more) || (!newer && cursor != 0) {
			page.Newer = events[0].ID
		}
		if newer || more {
			page.Older = events[len(events)-1].ID
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", styledPageCSP)
	_ = loginHistoryPage(page).Render(r.Context(), w)
}
