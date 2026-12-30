package control

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

type topologyNode struct {
	X, Y                        int
	Name, Label, Detail, Status string
	Wide                        bool
}

type topologyGraph struct {
	Height                    int
	Nodes                     []topologyNode
	Edges                     []string
	Watchers, Bouncers, Feeds int
}

type topologyBouncer struct {
	watcher, name, kind, version string
	pull                         int64
}

func (s *Store) consoleTopology(ctx context.Context, now time.Time) (topologyGraph, error) {
	var graph topologyGraph
	watchers, err := s.consoleWatchers(ctx, now, -1)
	if err != nil {
		return graph, err
	}
	bouncers, err := s.topologyBouncers(ctx)
	if err != nil {
		return graph, err
	}
	feeds, err := s.consoleFeeds(ctx, now)
	if err != nil {
		return graph, err
	}
	graph.Watchers, graph.Bouncers, graph.Feeds = len(watchers), len(bouncers), len(feeds)
	graph.Height = 84 + 62*max(2, len(watchers), len(bouncers), len(feeds))
	center := graph.Height/2 - 24
	graph.Nodes = append(graph.Nodes, topologyNode{260, center, "Control plane", "Control plane", "Private CAPI", "fresh", false})
	watcherY := make(map[string]int)
	for i, watcher := range watchers {
		y := topologyY(i, len(watchers), center)
		watcherY[watcher.Name] = y
		graph.Nodes = append(graph.Nodes, topologyNode{500, y, watcher.Name, topologyLabel(watcher.Name, 23), watcher.Status, watcher.Age, false})
		graph.edge(450, center, 500, y)
	}
	for i, bouncer := range bouncers {
		y := topologyY(i, len(bouncers), center)
		status, detail := "unknown", "No pull reported"
		if bouncer.pull > 0 {
			status, detail = "fresh", "Pulled "+consoleDate(bouncer.pull)+" UTC"
			if now.Unix()-bouncer.pull > 90*60 {
				status = "stale"
			}
		}
		name := bouncer.name
		if bouncer.kind != "" && bouncer.kind != name {
			name += " · " + bouncer.kind
		}
		graph.Nodes = append(graph.Nodes, topologyNode{740, y, name, topologyLabel(name, 35), detail, status, true})
		if wy, ok := watcherY[bouncer.watcher]; ok {
			graph.edge(690, wy, 740, y)
		}
	}
	for i, feed := range feeds {
		y := topologyY(i, len(feeds), center)
		detail, status := "Disabled", "unknown"
		if feed.Enabled {
			detail, status = "Enabled", "fresh"
			if feed.Count == 0 {
				detail, status = "Enabled · no active entries", "stale"
			}
			graph.edge(210, y, 260, center)
		}
		graph.Nodes = append(graph.Nodes, topologyNode{20, y, feed.Name, topologyLabel(feed.Name, 23), detail, status, false})
	}
	return graph, nil
}

func topologyY(index, count, center int) int { return center + (2*index-count+1)*31 }

func topologyLabel(name string, limit int) string {
	runes := []rune(name)
	if len(runes) <= limit {
		return name
	}
	return string(runes[:limit-1]) + "…"
}

func (g *topologyGraph) edge(x, y, endX, endY int) {
	mid := (x + endX) / 2
	g.Edges = append(g.Edges, fmt.Sprintf("M%d %d C%d %d %d %d %d %d", x, y+23, mid, y+23, mid, endY+23, endX, endY+23))
}

func (s *Store) topologyBouncers(ctx context.Context) ([]topologyBouncer, error) {
	type metricsRow struct{ watcher, kind, payload string }
	rows, err := consoleRows(ctx, s.db, "SELECT machine, kind, payload FROM metrics ORDER BY machine, kind", func(row *sql.Rows) (metricsRow, error) {
		var item metricsRow
		err := row.Scan(&item.watcher, &item.kind, &item.payload)
		return item, err
	})
	if err != nil {
		return nil, err
	}
	type key struct{ watcher, name string }
	unique := make(map[key]topologyBouncer)
	add := func(watcher, name, kind, version string, pull int64) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		k := key{watcher, name}
		if item, ok := unique[k]; !ok || pull >= item.pull {
			if version == "" {
				version = item.version
			}
			unique[k] = topologyBouncer{watcher, name, kind, version, pull}
		}
	}
	for _, row := range rows {
		switch row.kind {
		case "legacy":
			var report struct {
				Bouncers []struct {
					CustomName string `json:"custom_name"`
					Name       string `json:"name"`
					LastPull   string `json:"last_pull"`
					Version    string `json:"version"`
				} `json:"bouncers"`
			}
			if json.Unmarshal([]byte(row.payload), &report) == nil {
				for _, b := range report.Bouncers {
					pull, _ := time.Parse(time.RFC3339, b.LastPull)
					add(row.watcher, b.CustomName, b.Name, b.Version, max(0, pull.Unix()))
				}
			}
		case "usage":
			var report struct {
				Components []struct {
					Name     string `json:"name"`
					Type     string `json:"type"`
					LastPull int64  `json:"last_pull"`
					Version  string `json:"version"`
				} `json:"remediation_components"`
			}
			if json.Unmarshal([]byte(row.payload), &report) == nil {
				for _, b := range report.Components {
					add(row.watcher, b.Name, b.Type, b.Version, b.LastPull)
				}
			}
		}
	}
	bouncers := make([]topologyBouncer, 0, len(unique))
	for _, bouncer := range unique {
		bouncers = append(bouncers, bouncer)
	}
	slices.SortFunc(bouncers, func(a, b topologyBouncer) int {
		if cmp := strings.Compare(a.watcher, b.watcher); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.name, b.name)
	})
	return bouncers, nil
}
