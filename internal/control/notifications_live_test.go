//go:build live

package control

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestLiveDiscordNotifications(t *testing.T) {
	webhook := os.Getenv("DISCORD_WEBHOOK_URL")
	if webhook == "" {
		t.Skip("DISCORD_WEBHOOK_URL is not set")
	}
	destination := notificationDestination{Kind: "discord", URL: webhook}
	if !destination.valid() {
		t.Fatal("DISCORD_WEBHOOK_URL is not a valid Discord webhook")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	now := time.Now()
	bucket := now.Add(-5 * time.Minute).Truncate(time.Hour).Add(-time.Hour)
	if sendNotification(ctx, destination, surgeReading{Bucket: now.Unix(), Test: true}) != nil {
		t.Fatal("Discord test notification failed")
	}
	t.Log("Discord test notification accepted (HTTP 2xx)")

	s := newTestStore(t)
	if _, err := s.Provision(ctx, "discord-smoke"); err != nil {
		t.Fatal(err)
	}
	for hour := -6; hour <= 0; hour++ {
		blocked := 10
		if hour == 0 {
			blocked = 100
		}
		stamp := bucket.Add(time.Duration(hour)*time.Hour + time.Minute).Unix()
		if _, err := s.db.ExecContext(ctx, `INSERT INTO remediation_windows VALUES
			('discord-smoke', 'smoke', ?, 300, 'CAPI', 'packet', ?, 400)`, stamp, blocked); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.ExecContext(ctx, "INSERT INTO notification_rules VALUES ('live', 'Discord smoke test', 'discord', 50)"); err != nil {
		t.Fatal(err)
	}
	if err := s.runNotifications(ctx, now, NotificationDestinations{"discord": destination}, sendNotification); err != nil {
		t.Fatal(err)
	}
	var status string
	err := s.db.QueryRowContext(ctx, "SELECT status FROM notification_attempts WHERE rule = 'live' AND bucket = ?", bucket.Unix()).Scan(&status)
	if err != nil || status != "sent" {
		t.Fatal("Discord alert-rule notification did not succeed")
	}
	t.Log("Discord alert-rule notification accepted (HTTP 2xx)")
}
