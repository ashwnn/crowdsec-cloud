package control

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

type notificationEvent struct {
	Kind, Description, IP, CIDR, Country, AS, Engine, Decision, Duration, AlertID string
	Scenarios, Context                                                            []string
	Count                                                                         int
	At                                                                            time.Time
}

type discordField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"`
}

type discordFooter struct {
	Text    string `json:"text"`
	IconURL string `json:"icon_url,omitempty"`
}

type discordEmbed struct {
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Color       int            `json:"color"`
	Timestamp   time.Time      `json:"timestamp"`
	URL         string         `json:"url,omitempty"`
	Fields      []discordField `json:"fields,omitempty"`
	Footer      discordFooter  `json:"footer"`
}

func discordText(s string, n int) string {
	for i, r := range s {
		size := max(1, utf16.RuneLen(r))
		if size > n {
			return s[:i]
		}
		n -= size
	}
	return s
}

func discordPayload(d notificationDestination, e notificationEvent) any {
	title, color := "Security Alert", 0xe66656
	switch e.Kind {
	case "test":
		title, color = "Test Notification", 0x5685ed
	case "remediation.surge":
		title, color = "Attack Surge", 0xf3a448
	case "engine.offline":
		title, color = "Engine Offline", 0xe66656
	case "bouncer.offline":
		title, color = "Bouncer Offline", 0xe66656
	case "feed.failure":
		title, color = "Blocklist Refresh Failed", 0xf3a448
	}
	embed := discordEmbed{Title: title, Color: color, Description: discordText(e.Description, 4096),
		Timestamp: e.At.UTC(), Footer: discordFooter{Text: "CrowdSec Cloud"}}
	if base := d.consoleURL; base != nil {
		switch {
		case e.AlertID != "" && e.Engine != "":
			embed.URL = base.JoinPath("console", "alerts", "detail").String() + "?" + url.Values{"machine": {e.Engine}, "id": {e.AlertID}}.Encode()
		case validNotificationIP(e.IP):
			embed.URL = base.JoinPath("console", "alerts", "ip", e.IP).String()
		case e.Kind == "remediation.surge":
			embed.URL = base.JoinPath("console", "remediation").String()
		}
	}
	if d.LogoURL != "" {
		embed.Footer.IconURL = d.LogoURL
	}
	remaining := 6000 - len(utf16.Encode([]rune(embed.Description))) - len(title) - len(embed.Footer.Text)
	add := func(name, value string) {
		if value = strings.TrimSpace(value); value == "" || remaining <= len(name) || len(embed.Fields) >= 25 {
			return
		}
		value = discordText(value, min(1024, remaining-len(name)))
		if value != "" {
			embed.Fields = append(embed.Fields, discordField{name, value, true})
			remaining -= len(name) + len(utf16.Encode([]rune(value)))
		}
	}
	add("IP / CIDR", strings.TrimSpace(e.IP+" "+e.CIDR))
	if country := strings.ToUpper(e.Country); len(country) == 2 && country[0] >= 'A' && country[0] <= 'Z' && country[1] >= 'A' && country[1] <= 'Z' {
		add("Country", fmt.Sprintf("%c%c %s", 0x1f1e6+rune(country[0]-'A'), 0x1f1e6+rune(country[1]-'A'), country))
	}
	add("AS", e.AS)
	add("Scenarios", strings.Join(e.Scenarios, "\n"))
	add("Engine", e.Engine)
	add("Decision", strings.TrimSpace(e.Decision+" "+e.Duration))
	if e.Count > 0 {
		add("Alert Count", strconv.Itoa(e.Count))
	}
	add("Top Context", strings.Join(e.Context, "\n"))
	return struct {
		Username        string              `json:"username,omitempty"`
		AvatarURL       string              `json:"avatar_url,omitempty"`
		AllowedMentions map[string][]string `json:"allowed_mentions"`
		Embeds          []discordEmbed      `json:"embeds"`
	}{discordText(d.Username, 80), d.AvatarURL, map[string][]string{"parse": {}}, []discordEmbed{embed}}
}

func validNotificationIP(value string) bool {
	ip, err := netip.ParseAddr(value)
	return err == nil && ip.Zone() == ""
}

func validDiscordImage(raw string) bool {
	if raw == "" {
		return true
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && len(raw) <= 2048
}
