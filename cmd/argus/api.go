package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/MakksSh/Argus/internal/core"
	"github.com/MakksSh/Argus/internal/engine"
	"github.com/MakksSh/Argus/internal/subscription"
)

type change struct {
	Revision   *uint64 `json:"revision"`
	Generation *uint64 `json:"generation"`
	core.Connection
	URL       string  `json:"url"`
	Text      string  `json:"text"`
	UserAgent *string `json:"userAgent"`
}

var resourceID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,48}$`)
var privateLabel = regexp.MustCompile(`(?i)://|[@?&=]|[a-f0-9]{8}-[a-f0-9]{4}-|[a-z0-9_+-]{24,}|[[:cntrl:]]`)
var versionPattern = regexp.MustCompile(`^Xray ([0-9.]+) `)

func binaryVersion(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	cmd.Env = []string{}
	data, e := cmd.Output()
	if e == nil {
		if m := versionPattern.FindSubmatch(data); len(m) > 0 {
			return string(m[1])
		}
	}
	return "—"
}

func (p *panel) operation(w http.ResponseWriter, method, path, csrf string, input change) {
	repo, e := core.Open(p.root)
	if e != nil {
		problem(w, 500, "Хранилище недоступно")
		return
	}
	cfg, e := repo.Settings()
	if e != nil {
		problem(w, 500, "Не удалось прочитать настройки")
		return
	}
	state, e := repo.State()
	if e != nil {
		problem(w, 500, "Не удалось прочитать состояние")
		return
	}
	if method == "GET" {
		p.view(w, path, csrf, repo, cfg, state)
		return
	}
	if input.Revision == nil || input.Generation == nil || *input.Revision != cfg.Revision || *input.Generation != state.Generation {
		problem(w, 409, "Данные изменились. Обновите статус и повторите выбор.")
		return
	}
	parts := strings.Split(path, "/")
	if len(parts) < 2 || !resourceID.MatchString(parts[1]) {
		problem(w, 400, "Проверьте имя")
		return
	}
	id := parts[1]
	switch {
	case parts[0] == "routes" && len(parts) == 2 && method == "PUT" && input.Name == id:
		e = repo.Select(input.Connection, input.Revision)
	case parts[0] == "routes" && len(parts) == 2 && method == "DELETE":
		// A confirmed snapshot outlives stop. Verify live status under the
		// writer lock, never trust the browser's last observation.
		stopped := false
		if len(cfg.Connections) == 1 && state.Current != nil && state.Pending == nil {
			live, pid := p.liveStatus()
			stopped = live == "stopped" && pid == 0
		}
		e = repo.RemoveRoute(id, stopped)
	case parts[0] == "subscriptions" && len(parts) == 2 && method == "DELETE":
		_, e = repo.UpdateSource(id, "", "", "", true)
	case parts[0] == "subscriptions" && (len(parts) == 2 && method == "PUT" || len(parts) == 3 && parts[2] == "refresh" && method == "POST"):
		var userAgent string
		if method == "PUT" && input.UserAgent != nil {
			userAgent, e = subscription.NormalizeUserAgent(*input.UserAgent)
			if e != nil || input.Text != "" {
				problem(w, 400, "User-Agent: только для HTTPS, до 256 печатных символов ASCII")
				return
			}
			if input.URL == "" {
				e = repo.SetSourceUserAgent(id, userAgent)
				break
			}
		}
		if method == "POST" || input.URL != "" && userAgent == "" {
			secrets, err := repo.Secrets()
			if err != nil {
				problem(w, 500, "Источник недоступен")
				return
			}
			if method == "POST" {
				input.URL = secrets.URLs[id]
				input.Text = ""
			}
			userAgent = secrets.UserAgentForURL(id, input.URL)
		}
		if (input.URL == "") == (input.Text == "") || len(input.URL) > 8192 || len(input.Text) > 4<<20 {
			problem(w, 400, "Нужна HTTPS-подписка или файл до 4 МиБ")
			return
		}
		if input.URL != "" {
			b, err := p.fetch(input.URL, userAgent)
			if err != nil {
				problem(w, 502, "Подписка недоступна. Проверьте HTTPS-адрес. Каталог сохранён.")
				return
			}
			input.Text = string(b)
		}
		_, e = repo.UpdateSource(id, input.Text, input.URL, userAgent, false)
	case parts[0] == "runtime" && len(parts) == 2 && method == "POST" && slices.Contains([]string{"apply", "test", "rollback", "start", "stop", "restart"}, id):
		args := []string{id}
		if id == "apply" {
			args = append(args, "--revision", strconv.FormatUint(cfg.Revision, 10))
		}
		var out bytes.Buffer
		e = engine.Command(p.root, args, &out)
		p.record(id, out.String(), e)
		if e != nil {
			problem(w, 422, p.lastError)
			return
		}
	default:
		problem(w, 404, "Неизвестная операция")
		return
	}
	switch {
	case errors.Is(e, core.ErrLastRoute):
		problem(w, 409, "Оставьте одно подключение или остановите Xray в настройках.")
	case errors.Is(e, core.ErrConflict):
		problem(w, 409, "Обновите статус и повторите операцию")
	case errors.Is(e, core.ErrInUse):
		problem(w, 409, "Источник нужен выбранному или сохранённому маршруту. Сначала смените сервер.")
	case errors.Is(e, core.ErrSource):
		problem(w, 422, "Нет поддерживаемых узлов. Предыдущий каталог сохранён.")
	case e != nil:
		problem(w, 422, "Проверьте доступность узла, имя и адреса. Порты не должны пересекаться.")
	default:
		respond(w, 200, struct{}{})
	}
}

func (p *panel) liveStatus() (string, int) {
	var out bytes.Buffer
	if engine.Command(p.root, []string{"status"}, &out) == nil {
		status := "unavailable"
		pid := -1
		for _, line := range strings.Split(out.String(), "\n") {
			k, v, _ := strings.Cut(line, "=")
			switch k {
			case "state":
				status = v
			case "pid":
				if n, e := strconv.Atoi(v); e == nil {
					pid = n
				}
			}
		}
		if pid >= 0 {
			return status, pid
		}
	}
	return "unavailable", 0
}

func runtimeMessage(e error) string {
	text := e.Error()
	switch {
	case strings.Contains(text, "recovery failed") || strings.Contains(text, "could not be restored"):
		return "Откат не удался. Проверьте состояние Xray и доступность предыдущих серверов."
	case strings.Contains(text, "previous configuration restored"):
		return "Проверка не пройдена. Предыдущая конфигурация восстановлена и проверена."
	case strings.Contains(text, "selected node unavailable"):
		return "Выбранный сервер исчез. Выберите доступный узел."
	case strings.Contains(text, "argus-xray unavailable"):
		return "Служба argus-xray недоступна."
	case strings.Contains(text, "port is unavailable"):
		return "Порт уже занят. Измените настройки подключения."
	case strings.Contains(text, "validation failed"):
		return "Xray отклонил конфигурацию."
	case strings.Contains(text, "HTTPS") || strings.Contains(text, "UDP"):
		return "Проверка маршрута не пройдена. Проверьте HTTPS и UDP."
	case strings.Contains(text, "not running"):
		return "Xray не запущен."
	default:
		return "Операция Xray не выполнена. Проверьте службу и выбранные подключения."
	}
}

// Only explicit public fields cross the HTTP boundary. Outbounds, credentials,
// provider addresses and internal diagnostics must never be serialized here.
func (p *panel) view(w http.ResponseWriter, path, csrf string, r *core.Repository, cfg core.Settings, s core.State) {
	cat, e := r.Catalog()
	if e != nil {
		problem(w, 500, "Каталог недоступен")
		return
	}
	sec, e := r.Secrets()
	if e != nil {
		problem(w, 500, "Не удалось прочитать источники")
		return
	}
	cat.InitSources(s.LastImport)
	sources := []any{}
	members := map[string][]string{}
	var keys []string
	for k := range cat.Sources {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, id := range keys {
		v := cat.Sources[id]
		for _, node := range v.IDs {
			members[node] = append(members[node], id)
		}
		item := map[string]any{"id": id, "remote": sec.URLs[id] != "", "updated": v.Updated, "accepted": v.Summary.Accepted, "rejected": v.Summary.Rejected, "skipped": v.Summary.Skipped, "result": v.Summary.Result}
		if sec.URLs[id] != "" {
			item["userAgent"] = sec.UserAgent(id)
		}
		sources = append(sources, item)
	}
	nodes := []any{}
	add := func(n subscription.Node, missing bool) {
		name := n.Name
		if len(name) > 160 || privateLabel.MatchString(name) || name == fmt.Sprintf("%s:%d", n.Address, n.Port) || strings.Contains(name, n.Address) && n.Address != "" {
			name = n.Protocol + " · " + n.ID[:min(8, len(n.ID))]
		}
		nodes = append(nodes, map[string]any{"id": n.ID, "name": name, "protocol": n.Protocol, "network": n.Network, "security": n.Security, "missing": missing, "sources": append([]string{}, members[n.ID]...)})
	}
	for _, n := range cat.Nodes {
		add(n, false)
	}
	for _, n := range cat.Missing {
		add(n, true)
	}
	switch path {
	case "nodes":
		respond(w, 200, nodes)
	case "subscriptions":
		respond(w, 200, sources)
	case "inbounds":
		respond(w, 200, cfg.Connections)
	case "revisions":
		respond(w, 200, map[string]any{"revision": cfg.Revision, "generation": s.Generation, "lastChange": s.LastChange, "previous": s.Previous != nil})
	case "status":
		status, pid := p.liveStatus()
		if status != "unavailable" {
			s, e = r.State()
			if e != nil {
				problem(w, 500, "Не удалось обновить состояние")
				return
			}
		}
		binary, _ := engine.Binary()
		respond(w, 200, map[string]any{"csrf": csrf, "state": status, "pid": pid, "argusVersion": buildVersion, "channel": buildChannel, "commit": buildCommit, "version": binaryVersion(binary), "binary": binary, "revision": cfg.Revision, "generation": s.Generation, "desired": append([]core.Connection{}, cfg.Connections...), "confirmed": append([]core.Connection{}, s.Current.Routes()...), "previous": s.Previous != nil, "lastChange": s.LastChange, "check": p.check, "error": p.lastError, "subscriptions": sources, "nodes": nodes})
	default:
		problem(w, 404, "Не найдено")
	}
}

// Called under the same writer lock for Unix and HTTP commands.
func (p *panel) record(action, out string, err error) {
	switch action {
	case "apply", "test", "start", "stop", "restart", "rollback":
	default:
		return
	}
	p.lastError = ""
	if err != nil {
		p.lastError = runtimeMessage(err)
		p.check = ""
		return
	}
	if n := strings.Count(out, "relay_status=ok"); n > 0 {
		p.check = fmt.Sprintf("HTTPS и UDP: успешно · портов: %d · %s", n, time.Now().UTC().Format("15:04:05 UTC"))
	} else if action != "apply" {
		p.check = ""
	}
}
