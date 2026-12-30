import { z } from 'zod';

const s = z.string(), n = z.number(), b = z.boolean();
export function rows<T extends z.ZodType>(item: T) {
  return z.array(item).nullable().transform(list => list ?? []);
}

const alert = z.object({ Value: s, Scenario: s, Watcher: s, Reported: s, Exit: b, ID: s.optional(), Country: s.optional(), context: z.record(s, z.array(s)).optional() });
const watcher = z.object({ Name: s, DisplayName: s, State: s, Status: s, Reported: s, Age: s, Trend: s, Alerts: n });
const rank = z.object({ Name: s, Count: n, Width: n });
const setting = z.object({ Name: s, Detail: s, Date: s });
const policy = z.object({ Value: s, Reason: s, Expiry: s, Manual: b });
const feed = z.object({ ID: s, Name: s, Description: s, Terms: s, Refreshed: s, Provenance: s, Trend: s, Count: n, Enabled: b, Builtin: b,
  Category: s, SourceURL: s, RefreshInterval: s, Mode: s });
const node = z.object({ X: n, Y: n, Name: s, Label: s, Detail: s, Status: s, Wide: b });
const country = z.object({ Code: s, Name: s, Path: s, Count: n, Level: n });
const topology = z.object({ Height: n, Nodes: rows(node), Edges: rows(s), Watchers: n, Bouncers: n, Feeds: n });
const statistic = z.object({
  Signals: n, Watchers: n, Blocks: n, Allows: n,
  Origins: z.object({ Bans: n, Total: n, Parts: rows(z.object({ Name: s, Count: n, Color: n })) }),
  Scenarios: rows(rank), Countries: rows(rank), Networks: rows(rank), Map: rows(country),
});

export const overviewSchema = z.object({ stats: statistic, watchers: rows(watcher), alerts: rows(alert),
  series: rows(z.object({ timestamp: n, scenario: s, count: n })),
  range: z.object({ start: n, end: n, step: n }),
});
export const fleetSchema = z.object({ watchers: rows(watcher), agentConfigured: b, agentCA: b, agentLoopback: b });
const component = z.object({ Name: s, Engine: s, Version: s, State: s, Heartbeat: s });
export const stackSchema = z.object({ engines: rows(component), bouncers: rows(component),
  feeds: rows(feed.pick({ ID: true, Name: true, Enabled: true, Refreshed: true, Count: true })) });
const engineRule = z.object({ Target: s, Value: s, Reason: s, Expiry: s });
export const engineSchema = z.object({ id: s, name: s, state: z.enum(['active', 'revoked', 'archived']), version: s, health: s,
  lastSeen: s, tags: rows(s), bans: rows(engineRule), subscriptions: rows(engineRule),
});
const facet = z.object({ value: s, count: n });
const decision = z.object({ origin: s, scope: s, value: s, type: s, duration: s, scenario: s });
export const alertDetailSchema = z.object({ id: s, machine: s, version: s, value: s, scenario: s, country: s, asn: n, received: s,
  evidence: z.object({ scenario_hash: s.optional(), scenario_version: s.optional(), scenario_trust: s.optional(), kind: s.optional(),
    created_at: s.optional(), start_at: s.optional(), stop_at: s.optional(), simulated: b.optional(), events_count: n.optional(),
    capacity: n.optional(), leakspeed: s.optional(), decisions: rows(decision).optional(), IP: s.optional(), Range: s.optional(),
    Scope: s.optional(), ASName: s.optional(), labels: z.record(s, s).optional() }),
  context: z.record(s, z.array(s)), related: rows(alert),
});
export const scenarioDetailSchema = z.object({ trend: rows(z.object({ timestamp: n, count: n })), sources: rows(facet), engines: rows(facet) });
export const alertGroupsSchema = z.object({ groups: rows(z.object({ Value: s, Country: s, ASName: s, Reputation: s,
  First: n, Last: n, Started: n, Count: n, Scenarios: rows(facet), Kinds: rows(facet), Context: rows(facet),
})), page: n, hasNext: b });
export const alertsSchema = z.object({ alerts: rows(alert), page: n, hasNext: b,
  facets: z.object({ scenario: rows(facet), machine: rows(facet) }) });
export const alertIPSchema = alertsSchema.extend({ ip: s, feeds: rows(s), torExit: b, decisions: rows(policy) });
export const intelligenceSchema = z.object({ alertCount: n, engineCount: n, lastAlert: s.optional(),
  sources: rows(z.object({ name: s, terms: z.url({ protocol: /^https$/ }), license: s, status: s, detail: s.optional(), fetchedAt: s.optional() })),
});
export const policySchema = z.object({ policies: rows(policy) });
export const feedSchema = z.object({ feeds: rows(feed), entries: z.object({ Feed: s, Search: s, Previous: n, Next: n, Number: n, Entries: rows(setting) }) });
export const topologySchema = z.object({ topology });
export const settingsSchema = z.object({ Users: rows(z.object({ Name: s, Role: s, Disabled: b, LastAdmin: b })), Tokens: rows(setting), Audit: rows(setting) });
export const totpSchema = z.object({ enabled: b });
export const emptySchema = z.undefined();
export type Alert = z.infer<typeof alert>;
export type Rank = z.infer<typeof rank>;
export type Country = z.infer<typeof country>;
export type Topology = z.infer<typeof topology>;
