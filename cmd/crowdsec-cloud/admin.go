package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/ashwnn/crowdsec-cloud/internal/control"
)

func policy(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("policy", flag.ContinueOnError)
	path := flags.String("db", "crowdsec-cloud.db", "SQLite database")
	action := flags.String("action", "", "allow or ban")
	value := flags.String("value", "", "IP or CIDR")
	reason := flags.String("reason", "", "audit reason")
	ttl := flags.Duration("duration", time.Hour, "override lifetime")
	remove := flags.Bool("remove", false, "remove the override instead of setting it")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *action == "" || *value == "" || *reason == "" {
		return errors.New("usage: crowdsec-cloud policy --action allow|ban --value IP_OR_CIDR --reason REASON [--duration 1h|--remove]")
	}
	s, err := control.Open(ctx, *path)
	if err != nil {
		return err
	}
	defer s.Close()
	if *remove {
		return s.RemovePolicy(ctx, *action, *value, *reason)
	}
	return s.SetPolicy(ctx, *action, *value, *reason, *ttl)
}

func refreshFeed(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("refresh-feed", flag.ContinueOnError)
	path := flags.String("db", "crowdsec-cloud.db", "SQLite database")
	name := flags.String("source", "", "spamhaus-drop or tor-exits")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *name == "" {
		return errors.New("usage: crowdsec-cloud refresh-feed --source spamhaus-drop|tor-exits [--db PATH]")
	}
	s, err := control.Open(ctx, *path)
	if err != nil {
		return err
	}
	defer s.Close()
	count, err := s.RefreshFeed(ctx, *name)
	if err != nil {
		return err
	}
	_, err = fmt.Printf("Refreshed %s: %d entries\n", *name, count)
	return err
}
