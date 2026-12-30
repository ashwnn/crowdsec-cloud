package control

import (
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestDiscordPayloadGolden(t *testing.T) {
	base, _ := url.Parse("https://console.example.test")
	d := notificationDestination{Username: "Security Desk", AvatarURL: "https://example.test/avatar.png", consoleURL: base}
	at := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	for _, event := range []notificationEvent{
		{Kind: "test", Description: "Test delivery", At: at},
		{Kind: "alert.new", Description: "New detection", At: at, IP: "192.0.2.1", CIDR: "192.0.2.0/24", Country: "US",
			AS: "64500 Example", Engine: "edge", AlertID: "signal/test", Decision: "ban", Duration: "4h", Count: 2,
			Scenarios: []string{"ssh-bf"}, Context: []string{"target_user: root"}},
	} {
		golden, err := os.ReadFile("testdata/discord-" + event.Kind + ".json")
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(discordPayload(d, event))
		if err != nil || string(got) != strings.TrimSpace(string(golden)) {
			t.Errorf("%s: %s (%v)", event.Kind, got, err)
		}
	}
}

func TestDiscordPayloadLimits(t *testing.T) {
	e := notificationEvent{Description: strings.Repeat("🛡", 3000), AS: strings.Repeat("a", 2000), Engine: strings.Repeat("b", 2000)}
	raw, err := json.Marshal(discordPayload(notificationDestination{}, e))
	var got struct{ Embeds []discordEmbed }
	if err != nil || json.Unmarshal(raw, &got) != nil || len(got.Embeds) != 1 {
		t.Fatal("invalid Discord payload")
	}
	embed := got.Embeds[0]
	length := len(embed.Title) + len(embed.Footer.Text) + len(utf16.Encode([]rune(embed.Description)))
	for _, field := range embed.Fields {
		if len(field.Value) > 1024 {
			t.Fatal("oversized field")
		}
		length += len(field.Name) + len(field.Value)
	}
	if length > 6000 || len(utf16.Encode([]rune(embed.Description))) != 4096 {
		t.Fatalf("unexpected embed length: %d", length)
	}
}
