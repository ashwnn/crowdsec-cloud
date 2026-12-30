package control

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const fireholOrigin = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/"

type catalogueFeed struct {
	name, category, url, terms string
}

var thirdPartyFeeds = map[string]catalogueFeed{
	"greensnow":    {"GreenSnow", "General", fireholOrigin + "greensnow.ipset", "https://greensnow.co/"},
	"sslproxies":   {"SSL Proxies", "Actors", fireholOrigin + "sslproxies.ipset", "https://www.sslproxies.org/"},
	"botscout":     {"BotScout", "General", fireholOrigin + "botscout.ipset", "https://botscout.com/"},
	"cybercrime":   {"Cybercrime Tracker", "Actors", fireholOrigin + "cybercrime.ipset", "https://cybercrime-tracker.net/"},
	"cruzit":       {"CruzIT Web Attacks", "Behaviors", fireholOrigin + "iblocklist_cruzit_web_attacks.netset", "https://www.iblocklist.com/list?list=czvaehmjpsnwwttrdoyl"},
	"voipbl":       {"VoIP Blacklist", "Behaviors", "https://www.voipbl.org/update/", "https://www.voipbl.org/"},
	"free-proxies": {"Free SOCKS Proxies", "Actors", fireholOrigin + "socks_proxy.ipset", "https://free-proxy-list.net/"},
}

func builtinFeed(name string) bool {
	_, found := thirdPartyFeeds[name]
	return found || name == "spamhaus-drop" || name == "tor-exits"
}

func parseAddressFeed(raw []byte) (feedSnapshot, error) {
	snap := feedSnapshot{metadata: json.RawMessage(`{}`)}
	scan := bufio.NewScanner(bytes.NewReader(raw))
	for scan.Scan() {
		line, _, _ := strings.Cut(scan.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		value, _ := address(line)
		if value == "" || asPrefix(value).Bits() == 0 {
			return feedSnapshot{}, fmt.Errorf("invalid IP or CIDR at record %d", len(snap.values)+1)
		}
		snap.values = append(snap.values, value)
	}
	if err := scan.Err(); err != nil {
		return feedSnapshot{}, err
	}
	if len(snap.values) == 0 {
		return feedSnapshot{}, errors.New("empty feed")
	}
	return snap, nil
}
