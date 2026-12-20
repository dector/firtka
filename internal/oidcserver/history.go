package oidcserver

import (
	"context"
	"html/template"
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
	_ = loginHistoryPage.Execute(w, page)
}

var loginHistoryPage = template.Must(template.New("history").Parse(`<!doctype html>
<html lang="en">
<head>{{template "head" "history"}}</head>
<body>
{{template "header" "history"}}
<main class="shell">
  <div>
    <h1>Login history</h1>
    <p class="description">Successful and failed Firtka sign-ins, newest first.</p>
  </div>
  <div class="table-panel history-table">
    {{if .Events}}
    <table aria-label="Login attempts">
      <thead><tr><th scope="col">Time (UTC)</th><th scope="col">Username</th><th scope="col">Target</th><th scope="col">Outcome</th></tr></thead>
      <tbody>
        {{range .Events}}
        <tr>
          <td><time datetime="{{.Time.Format "2006-01-02T15:04:05Z07:00"}}">{{.Time.Format "2006-01-02 15:04:05"}}</time></td>
          <td>{{.Username}}</td>
          <td>{{if .ServiceName}}{{.ServiceName}}{{else if .ClientID}}{{.ClientID}}{{else}}Admin console{{end}}</td>
          <td>{{if .Succeeded}}Succeeded{{else}}Failed{{end}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{else if .HasCursor}}<p class="empty">No login attempts on this page.</p>
    {{else}}<p class="empty">No login attempts have been recorded yet.</p>{{end}}
  </div>
  {{if or .Newer .Older .HasCursor}}
  <nav class="history-pagination" aria-label="History pages">
    {{if .HasCursor}}<a href="./history">Latest</a>{{end}}
    {{if .Newer}}<a href="?after={{.Newer}}">Newer</a>{{end}}
    {{if .Older}}<a href="?before={{.Older}}">Older</a>{{end}}
  </nav>
  {{end}}
</main>
{{template "footer"}}
</body>
</html>` + managementShell))
