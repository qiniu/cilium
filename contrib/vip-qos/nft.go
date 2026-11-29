// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

type nft struct{ binary string }

func (n nft) run(ctx context.Context, input string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, n.binary, args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("nft %v: %w: %s", args, err, out)
	}
	return out, nil
}

type inventory struct {
	present, base, vipMap, legacy bool
	rates                         rates
	broken                        map[listener]bool
}
type listing struct {
	Objects []struct {
		Table *struct{ Name, Comment, Family string }
		Chain *struct {
			Name, Hook, Type, Policy string
			Prio                     int
		}
		Map  *struct{ Name string }
		Rule *struct {
			Chain string
			Expr  []map[string]json.RawMessage
		}
	} `json:"nftables"`
}

func (n nft) read(ctx context.Context) (inventory, error) {
	s := inventory{rates: rates{}}
	out, err := n.run(ctx, "", "-j", "list", "tables", "ip")
	if err != nil {
		return s, err
	}
	var tables listing
	if err = json.Unmarshal(out, &tables); err != nil {
		return s, err
	}
	for _, o := range tables.Objects {
		if t := o.Table; t != nil && t.Family == "ip" && t.Name == table {
			s.legacy = t.Comment == legacyOwner
			if t.Comment != owner && !s.legacy {
				return s, fmt.Errorf("refusing to modify foreign table %s", table)
			}
			s.present = true
			break
		}
	}
	if !s.present || s.legacy {
		return s, nil
	}
	out, err = n.run(ctx, "", "-j", "list", "table", "ip", table)
	if err != nil {
		return s, err
	}
	var state listing
	if err = json.Unmarshal(out, &state); err != nil {
		return s, err
	}
	rules := map[string][][]map[string]json.RawMessage{}
	for _, o := range state.Objects {
		if o.Rule != nil {
			rules[o.Rule.Chain] = append(rules[o.Rule.Chain], o.Rule.Expr)
		}
		if o.Map != nil && o.Map.Name == "vips" {
			s.vipMap = true
		}
		if o.Chain != nil && o.Chain.Name == "pre" {
			if o.Chain.Hook != "prerouting" || o.Chain.Type != "filter" || o.Chain.Prio != -310 || o.Chain.Policy != "accept" {
				return s, fmt.Errorf("invalid prerouting chain in %s", table)
			}
			s.base = true
		}
		if o.Chain == nil || o.Chain.Name == "pre" {
			continue
		}
		key, rate, e := parseChain(o.Chain.Name)
		if e != nil {
			return s, e
		}
		if _, ok := s.rates[key]; ok {
			return s, fmt.Errorf("duplicate installed listener %s", key)
		}
		s.rates[key] = rate
	}
	for key, rate := range s.rates {
		if !intact(rules[chainName(key, rate)], rate) {
			if s.broken == nil {
				s.broken = map[listener]bool{}
			}
			s.broken[key] = true
		}
	}
	return s, nil
}

func burstBytes(rate uint64) uint64 { return max(uint64(65536), rate/20) }
func intact(rules [][]map[string]json.RawMessage, rate uint64) bool {
	if rate == 0 {
		return len(rules) == 1 && len(rules[0]) == 2 && rules[0][0]["counter"] != nil && rules[0][1]["drop"] != nil
	}
	if len(rules) != 2 || len(rules[0]) != 3 || len(rules[1]) != 2 || rules[0][1]["counter"] == nil || rules[0][2]["drop"] == nil || rules[1][0]["counter"] == nil || rules[1][1]["return"] == nil {
		return false
	}
	var l struct {
		Rate, Burst uint64
		Per         string
		Inv         bool
		RateUnit    string `json:"rate_unit"`
		BurstUnit   string `json:"burst_unit"`
	}
	if json.Unmarshal(rules[0][0]["limit"], &l) != nil {
		return false
	}
	units := map[string]uint64{"bytes": 1, "kbytes": 1024, "mbytes": 1 << 20, "gbytes": 1 << 30}
	return l.Inv && l.Per == "second" && l.Rate*units[l.RateUnit] == rate && l.Burst*units[l.BurstUnit] == burstBytes(rate)
}

// One atomic nft transaction. Keep an unchanged listener's chain, token bucket
// and counters, even when another listener changes or the watcher restarts.
func (c config) batch(old inventory, wanted rates) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	if len(wanted) == 0 {
		if old.present {
			line("delete table ip %s", table)
		}
		return b.String()
	}
	// Replace the owned v1 IP-only map in the same transaction. An old
	// wildcard must not shadow the new per-listener decision.
	if old.legacy {
		line("delete table ip %s", table)
		old = inventory{}
	}
	if !old.present {
		line("create table ip %s { comment %q; }", table, owner)
	}
	if !old.base {
		line("add chain ip %s pre { type filter hook prerouting priority -310; policy accept; }", table)
	} else {
		line("flush chain ip %s pre", table)
	}
	if !old.vipMap {
		line("add map ip %s vips { type ipv4_addr . inet_proto . inet_service : verdict; }", table)
	} else {
		line("flush map ip %s vips", table)
	}
	sortedListeners := func(m rates) []listener {
		return slices.SortedFunc(maps.Keys(m), func(a, b listener) int {
			return cmp.Or(a.ip.Compare(b.ip), cmp.Compare(a.proto, b.proto), cmp.Compare(a.port, b.port))
		})
	}
	for _, key := range sortedListeners(old.rates) {
		rate := old.rates[key]
		if next, ok := wanted[key]; !ok || rate != next || old.broken[key] {
			ch := chainName(key, rate)
			line("flush chain ip %s %s", table, ch)
			line("delete chain ip %s %s", table, ch)
		}
	}
	for _, key := range sortedListeners(wanted) {
		rate := wanted[key]
		ch := chainName(key, rate)
		if prev, ok := old.rates[key]; !ok || prev != rate || old.broken[key] {
			line("add chain ip %s %s", table, ch)
			if rate == 0 {
				line("add rule ip %s %s counter drop", table, ch)
			} else {
				burst := burstBytes(rate)
				line("add rule ip %s %s limit rate over %d bytes/second burst %d bytes counter drop", table, ch, rate, burst)
				line("add rule ip %s %s counter return", table, ch)
			}
		}
		line("add element ip %s vips { %s : jump %s }", table, key, ch)
	}
	devices := make([]string, len(c.devices))
	for i, s := range c.devices {
		devices[i] = strconv.Quote(s)
	}
	line("add rule ip %s pre iifname { %s } ip saddr { %s } meta l4proto { tcp, udp, sctp } ip daddr . meta l4proto . th dport vmap @vips", table, strings.Join(devices, ", "), strings.Join(c.prefixes, ", "))
	return b.String()
}
