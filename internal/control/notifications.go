package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

type NotificationDestinations map[string]notificationDestination

type notificationDestination struct {
	Kind, URL, Address, From, To, Username, Password string
	AvatarURL, LogoURL                               string
	consoleURL                                       *url.URL
}

func (d NotificationDestinations) SetConsoleURL(base *url.URL) {
	for id, dest := range d {
		dest.consoleURL = base
		d[id] = dest
	}
}

func ParseNotificationDestinations(raw string) (NotificationDestinations, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var destinations NotificationDestinations
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if !json.Valid([]byte(raw)) || decoder.Decode(&destinations) != nil || len(destinations) > 32 {
		return nil, errors.New("invalid notification destinations")
	}
	for id, d := range destinations {
		if !machinePattern.MatchString(id) || !d.valid() {
			return nil, errors.New("invalid notification destination configuration")
		}
	}
	return destinations, nil
}

func (d notificationDestination) valid() bool {
	if d.Kind == "smtp" {
		host, port, err := net.SplitHostPort(d.Address)
		from, e1 := mail.ParseAddress(d.From)
		to, e2 := mail.ParseAddress(d.To)
		return err == nil && host != "" && port == "465" && e1 == nil && e2 == nil &&
			from.Address == d.From && to.Address == d.To && !strings.ContainsAny(d.From+d.To, "\r\n") &&
			(d.Username == "") == (d.Password == "")
	}
	u, err := url.Parse(d.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" ||
		(u.Port() != "" && u.Port() != "443") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	switch d.Kind {
	case "slack":
		return host == "hooks.slack.com" && strings.HasPrefix(u.Path, "/services/")
	case "discord":
		return host == "discord.com" && strings.HasPrefix(u.Path, "/api/webhooks/") && validDiscordImage(d.AvatarURL) && validDiscordImage(d.LogoURL)
	case "webhook":
		return true
	}
	return false
}

var nonPublicNotificationNetworks = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
}

func notificationPublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		(ip.Is4() || netip.MustParsePrefix("2000::/3").Contains(ip)) &&
		!slices.ContainsFunc(nonPublicNotificationNetworks, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func dialNotification(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("notification destination lookup failed")
	}
	for _, ip := range ips {
		if !notificationPublicIP(ip) {
			return nil, errors.New("notification destination must resolve to public IPs")
		}
	}
	var dialer net.Dialer
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, errors.New("notification connection failed")
}

var notificationHTTP = &http.Client{
	Transport:     &http.Transport{DialContext: dialNotification, DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func sendNotification(ctx context.Context, d notificationDestination, event surgeReading) error {
	return deliverNotification(ctx, d, event, notificationHTTP, sendNotificationMail)
}

func deliverNotification(ctx context.Context, d notificationDestination, event surgeReading, httpClient *http.Client, sendMail func(context.Context, notificationDestination, string) error) error {
	message := fmt.Sprintf("CrowdSec Cloud: %.0f packets blocked in the hour starting %s (baseline %.1f/hour).",
		event.Blocked, time.Unix(event.Bucket, 0).UTC().Format(time.RFC3339), event.Baseline)
	e := notificationEvent{Kind: "remediation.surge", Description: message, At: time.Unix(event.Bucket, 0)}
	if event.Test {
		e.Kind, e.Description = "test", "This is a test notification from your CrowdSec Cloud workspace."
	}
	return deliverEvent(ctx, d, e, &event, httpClient, sendMail)
}

func deliverEvent(ctx context.Context, d notificationDestination, e notificationEvent, reading *surgeReading, httpClient *http.Client,
	sendMail func(context.Context, notificationDestination, string) error) error {
	if d.Kind == "smtp" {
		return sendMail(ctx, d, e.Description)
	}
	var payload any = map[string]any{"event": e.Kind, "message": e.Description, "reading": reading}
	switch d.Kind {
	case "slack":
		payload = map[string]string{"text": e.Description}
	case "discord":
		payload = discordPayload(d, e)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("notification delivery status %d", resp.StatusCode)
	}
	return nil
}

func sendNotificationMail(ctx context.Context, d notificationDestination, message string) error {
	host, _, err := net.SplitHostPort(d.Address)
	if err != nil {
		return err
	}
	conn, err := dialNotification(ctx, "tcp", d.Address)
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
	}
	secure := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err := secure.HandshakeContext(ctx); err != nil {
		return err
	}
	client, err := smtp.NewClient(secure, host)
	if err != nil {
		return err
	}
	if d.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", d.Username, d.Password, host)); err != nil {
			return err
		}
	}
	if err := client.Mail(d.From); err != nil {
		return err
	}
	if err := client.Rcpt(d.To); err != nil {
		return err
	}
	data, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(data, "From: %s\r\nTo: %s\r\nSubject: CrowdSec Cloud remediation surge\r\n\r\n%s\r\n", d.From, d.To, message); err != nil {
		return err
	}
	return data.Close()
}

type notificationRule struct {
	ID, Name, Destination        string
	Minimum                      int
	Events, Destinations, Filter string
	Throttle                     int
	Created                      int64
}

func (s *Store) notificationRules(ctx context.Context) ([]notificationRule, error) {
	return consoleRows(ctx, s.db, `SELECT id,name,destination,minimum,COALESCE(events,'remediation.surge'),
		COALESCE(destinations,destination),COALESCE(filter,''),COALESCE(throttle,0),COALESCE(created,0)
		FROM notification_rules LEFT JOIN notification_rule_options ON rule=id ORDER BY name,id`, func(row *sql.Rows) (notificationRule, error) {
		var rule notificationRule
		err := row.Scan(&rule.ID, &rule.Name, &rule.Destination, &rule.Minimum, &rule.Events, &rule.Destinations, &rule.Filter, &rule.Throttle, &rule.Created)
		return rule, err
	})
}

func (a *api) notificationView(w http.ResponseWriter, r *http.Request, _ consoleIdentity) {
	rules, err := a.store.notificationRules(r.Context())
	if err != nil {
		failure(w, err)
		return
	}
	destinations := make(map[string]string, len(a.config.Notifications))
	for id, d := range a.config.Notifications {
		destinations[id] = d.Kind
	}
	history, err := a.store.notificationHistory(r.Context())
	if err != nil {
		failure(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"rules": rules, "destinations": destinations, "history": history})
}

func (a *api) notificationChange(w http.ResponseWriter, r *http.Request, who consoleIdentity) {
	form, ok := consoleJSONValues(w, r)
	if !ok {
		return
	}
	id, op := form.Get("id"), form.Get("operation")
	name, destination := strings.TrimSpace(form.Get("name")), form.Get("destination")
	if op == "test" {
		a.testNotification(w, r, who, destination)
		return
	}
	events, dests, filter := form.Get("events"), form.Get("destinations"), strings.TrimSpace(form.Get("filter"))
	throttle, throttleErr := strconv.Atoi(form.Get("throttle"))
	if form.Get("throttle") == "" {
		throttleErr = nil
	}
	if dests == "" {
		dests = destination
	}
	if events == "" {
		events = "remediation.surge"
	}
	destination, _, _ = strings.Cut(dests, ",")
	minimum, parseErr := strconv.Atoi(form.Get("minimum"))
	if (op == "add" || op == "edit") && validNotificationOptions(a.config.Notifications, events, dests) && name != "" && len(name) <= 100 &&
		parseErr == nil && minimum >= 1 && minimum <= 1_000_000_000 && throttleErr == nil && throttle >= 0 && throttle <= 1440 && len(filter) <= 128 {
		if op == "add" {
			id = randomConsoleToken()
		}
	} else if op != "delete" {
		replyError(w, http.StatusBadRequest, "invalid notification rule")
		return
	}
	if id == "" || len(id) > 64 {
		replyError(w, http.StatusBadRequest, "invalid notification rule")
		return
	}
	err := a.store.consoleChange(r.Context(), who.Name, "notification."+op, id, func(tx *sql.Tx) error {
		if op == "delete" {
			_, err := tx.ExecContext(r.Context(), "DELETE FROM notification_rules WHERE id = ?", id)
			return err
		}
		var result sql.Result
		var err error
		if op == "edit" {
			result, err = tx.ExecContext(r.Context(), "UPDATE notification_rules SET name=?,destination=?,minimum=? WHERE id=?", name, destination, minimum, id)
		} else {
			result, err = tx.ExecContext(r.Context(), "INSERT INTO notification_rules SELECT ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM notification_rules) < 32", id, name, destination, minimum)
		}
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
		_, err = tx.ExecContext(r.Context(), `INSERT INTO notification_rule_options VALUES (?,?,?,?,?,?)
			ON CONFLICT(rule) DO UPDATE SET events=excluded.events,destinations=excluded.destinations,filter=excluded.filter,throttle=excluded.throttle`,
			id, events, dests, filter, throttle, time.Now().Unix())
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		replyError(w, http.StatusConflict, "notification rule not found or limit reached")
	} else if err != nil {
		failure(w, err)
	} else {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Store) RunNotifications(ctx context.Context, destinations NotificationDestinations, report func(error)) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if err := s.runNotifications(ctx, time.Now(), destinations, sendNotification); err != nil && ctx.Err() == nil {
			report(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Store) runNotifications(ctx context.Context, now time.Time, destinations NotificationDestinations, deliver func(context.Context, notificationDestination, surgeReading) error) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM remediation_windows WHERE stamp < ?", now.AddDate(0, 0, -90).Unix()); err != nil {
		return err
	}
	event, err := s.remediationSurge(ctx, now)
	if err != nil || len(destinations) == 0 {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM notification_attempts WHERE bucket < ?", event.Bucket-7*86400); err != nil {
		return err
	}
	rules, err := s.notificationRules(ctx)
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if rule.Created != 0 && (rule.Events != "remediation.surge" || rule.Destinations != rule.Destination || rule.Filter != "" || rule.Throttle != 0) {
			if err := s.runEventRule(ctx, now, rule, event, destinations, func(ctx context.Context, d notificationDestination, e notificationEvent) error {
				return deliverEvent(ctx, d, e, nil, notificationHTTP, sendNotificationMail)
			}); err != nil {
				return err
			}
			continue
		}
		destination, ok := destinations[rule.Destination]
		if !ok || !event.triggered(float64(rule.Minimum)) {
			continue
		}
		result, err := s.db.ExecContext(ctx, `INSERT INTO notification_attempts VALUES (?, ?, 'pending', 1)
			ON CONFLICT(rule,bucket) DO UPDATE SET attempts=attempts+1
			WHERE status!='sent' AND attempts<3`, rule.ID, event.Bucket)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		deadline, cancel := context.WithTimeout(ctx, 8*time.Second)
		status := "sent"
		if deliver(deadline, destination, event) != nil {
			status = "failed"
		}
		cancel()
		if _, err := s.db.ExecContext(ctx, "UPDATE notification_attempts SET status=? WHERE rule=? AND bucket=?", status, rule.ID, event.Bucket); err != nil {
			return err
		}
	}
	return nil
}
