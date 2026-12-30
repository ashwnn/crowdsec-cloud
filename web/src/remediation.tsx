import { lazy, Suspense, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { z } from 'zod';
import { send, useQuery } from './api';
import type { Session } from './api';
import { emptySchema, rows } from './schema';
import { withPeriod } from './time';
import { Button, Data, Empty, Feedback, Field, Loading, PageHeading, Section, Table, count, fields, useAction } from './ui';

const reading = z.object({ Blocked: z.number(), Baseline: z.number(), Hours: z.number() });
const totals = z.object({ Machine: z.string(), Bouncer: z.string(), Origin: z.string(), Unit: z.string(), Dropped: z.number(), Processed: z.number() });
const point = z.object({ Day: z.number(), Label: z.string(), Value: z.number() });
const analytics = z.object({ totals: rows(totals), daily: rows(point), previous: rows(point), intents: rows(point), surge: reading, surging: z.boolean() });
const rule = z.object({ ID: z.string(), Name: z.string(), Destination: z.string(), Minimum: z.number() });
const notificationSchema = z.object({ rules: z.array(rule).nullable(), destinations: z.record(z.string(), z.string()) });
const DailyBars = lazy(() => import('./charts').then(m => ({ default: m.DailyBars })));
const unitLabels = { byte: 'Bytes', packet: 'Packets', request: 'Requests' } as const;
const units = ['byte', 'packet', 'request'] as const;
const percent = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 1 });

export function Remediation({ session }: { session: Session }) {
  const [params, setParams] = useSearchParams();
  const [unit, setUnit] = useState<typeof units[number]>('packet');
  const [estimate, setEstimate] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const { query, refresh } = useQuery('remediation?' + params, analytics);
  return <>
    <PageHeading title="Remediation Metrics" hint="Measure dropped traffic and investigate the detections behind it." />
    <form className="tool-row" key={params.toString()} onSubmit={event => {
      event.preventDefault();
      const values = fields(event);
      const next = values.days ? withPeriod(params, Number(values.days) * 86400, Math.floor(Date.now() / 1000)) : new URLSearchParams(params);
      for (const key of ['machine', 'tag']) {
        if (values[key]?.trim()) next.set(key, values[key].trim()); else next.delete(key);
      }
      setParams(next);
    }}>
      <Field label="Engine ID" name="machine" defaultValue={params.get('machine') ?? ''} />
      <Field label="Engine tag" name="tag" defaultValue={params.get('tag') ?? ''} />
      <label className="field">Range<select name="days"><option value="">Current time range</option>{[1, 7, 14, 30, 90].map(days =>
        <option key={days} value={days}>Last {days} {days === 1 ? 'day' : 'days'}</option>)}</select></label>
      <Button>Apply filters</Button>
    </form>
    <Data query={query} onRetry={refresh}>{data => {
      const aggregate = (label: string) => data.daily.filter(p => p.Label === label).reduce((sum, p) => sum + p.Value, 0);
      const packets = aggregate('packet'), requests = aggregate('request'), bytes = aggregate('byte');
      const usePacketEstimate = estimate && unit === 'byte' && !data.daily.some(p => p.Label === 'byte');
      const selected = data.daily.filter(p => p.Label === (usePacketEstimate ? 'packet' : unit));
      const points = selected.map(p => ({ ...p, Label: unitLabels[unit], Value: p.Value * (usePacketEstimate ? 512 : 1) }));
      const total = points.reduce((sum, p) => sum + p.Value, 0);
      const previous = (data.previous.find(p => p.Label === (usePacketEstimate ? 'packet' : unit))?.Value ?? 0) * (usePacketEstimate ? 512 : 1);
      const origins = new Map<string, number>();
      for (const item of data.totals.filter(item => item.Unit === (usePacketEstimate ? 'packet' : unit))) {
        const key = item.Origin || 'Not reported';
        origins.set(key, (origins.get(key) ?? 0) + item.Dropped * (usePacketEstimate ? 512 : 1));
      }
      const intents = new Map<string, number>();
      for (const p of data.intents) intents.set(p.Label, (intents.get(p.Label) ?? 0) + p.Value);
      const ranks = [...intents].sort((a, b) => b[1] - a[1]);
      const observed = ranks.reduce((sum, [, n]) => sum + n, 0);
      const logLines = requests || packets;
      return <>
        <Section title="Malicious Traffic Discarded" hint={usePacketEstimate ? 'Estimated bytes: 512 per dropped packet. No byte counter was reported.' :
          'Raw counters are reported by bouncers. Changes compare the preceding range of the same length.'}>
          <div className="tool-row" aria-label="Dropped traffic units">
            {units.map(key => <Button key={key} aria-pressed={unit === key} className={unit === key ? 'primary' : undefined}
              onClick={() => setUnit(key)}>{unitLabels[key]} dropped</Button>)}
            <Button aria-pressed={estimate} onClick={() => setEstimate(!estimate)}>{estimate ? 'Estimation' : 'Raw'}</Button>
          </div>
          <div className="section-foot"><strong>{count.format(total)} {unitLabels[unit].toLowerCase()} dropped</strong>
            {' · '}{previous ? percent.format((total - previous) / previous) + ' vs. previous range' : 'No previous baseline'}</div>
          {points.length ? <Suspense fallback={<Loading />}><DailyBars points={points} label={'Daily dropped ' + unitLabels[unit].toLowerCase()} /></Suspense> :
            <Empty>No counters reported for this unit.</Empty>}
          {origins.size > 0 && <Table columns={['Blocklist / Origin', 'Dropped', 'Share']}>{[...origins].sort((a, b) => b[1] - a[1]).map(([origin, value]) =>
            <tr key={origin}><td>{origin}</td><td>{count.format(value)}</td><td>{total ? percent.format(value / total) : '—'}</td></tr>)}</Table>}
        </Section>
        <Section title="Projected Resources Saved" hint="Illustrative estimates, not measured savings. Assumes 1 KiB of outgoing traffic and 160 bytes of log storage per blocked request or packet.">
          <Table columns={['Outgoing Traffic', 'Log Lines', 'Log Storage', 'Reported Dropped Bytes']}><tr>
            <td>{count.format(logLines * 1024)} bytes</td><td>{count.format(logLines)}</td><td>{count.format(logLines * 160)} bytes</td>
            <td>{count.format(bytes)} bytes</td></tr></Table>
        </Section>
        <Section title="Distribution of Malicious Intents" hint="Estimated behavior from scenario names in reported alerts, not a count of blocked requests.">
          {ranks.length ? <><Suspense fallback={<Loading />}><DailyBars points={data.intents} label="Daily signals by attack behavior" /></Suspense>
            <Table columns={['Behavior', 'Signals', 'Share']}>{ranks.slice(0, showAll ? ranks.length : 5).map(([label, value]) =>
              <tr key={label}><td>{label}</td><td>{count.format(value)}</td><td>{percent.format(value / observed)}</td></tr>)}</Table>
            {ranks.length > 5 && <div className="section-foot"><Button onClick={() => setShowAll(!showAll)}>{showAll ? 'Show fewer' : 'Show all'}</Button></div>}</> :
            <Empty>No signals reported in this range.</Empty>}
        </Section>
      <Section title="Traffic by Bouncer" hint="Reported windows ending in the selected time range. Processed counts may not include origin labels.">
        {data.totals?.length ? <Table columns={['Engine', 'Bouncer', 'Origin', 'Unit', 'Blocked', 'Processed']}>
          {data.totals.map(item => <tr key={JSON.stringify([item.Machine, item.Bouncer, item.Origin, item.Unit])}>
            <td className="whitespace-nowrap">{item.Machine}</td><td className="whitespace-nowrap">{item.Bouncer}</td><td>{item.Origin || 'Not reported'}</td>
            <td>{item.Unit}</td><td className="tabular-nums">{count.format(item.Dropped)}</td><td className="tabular-nums">{count.format(item.Processed)}</td></tr>)}
        </Table> : <Empty>No remediation metrics reported in this range.</Empty>}
      </Section>
    </>;
    }}</Data>
    {session.role === 'admin' && <Notifications session={session} />}
  </>;
}

export function AttackSurges() {
  const { query, refresh } = useQuery('remediation', analytics);
  return <><PageHeading title="Attack Surges" hint="Compare the latest completed UTC hour with the preceding 24 hours of reported telemetry." />
    <Data query={query} onRetry={refresh}>{data => <Section title="Packet Surge" hint="A surge requires at least six reporting hours, 50 dropped packets and three times the baseline.">
      <Table columns={['Status', 'Blocked Packets', 'Baseline per Hour', 'Hours Reported']}>
        <tr><td>{data.surge.Hours < 6 ? 'Collecting baseline' : data.surging ? 'Surge detected' : 'No surge detected'}</td>
          <td>{count.format(data.surge.Blocked)}</td><td>{count.format(Math.round(data.surge.Baseline))}</td><td>{data.surge.Hours}</td></tr>
      </Table>
    </Section>}</Data>
    <Link className="button" to="/remediation">View remediation metrics</Link>
  </>;
}

const component = z.object({ Name: z.string(), Engine: z.string(), Version: z.string(), State: z.string(), Heartbeat: z.string() });
const stackSchema = z.object({ engines: rows(component), bouncers: rows(component),
  feeds: rows(z.object({ ID: z.string(), Name: z.string(), Enabled: z.boolean(), Refreshed: z.string(), Count: z.number() })) });

export function StackHealth() {
  const { query, refresh } = useQuery('stack-health', stackSchema);
  return <><PageHeading title="Stack Health" hint="Last reported engine and bouncer activity. Offline means no heartbeat for 90 minutes; it is not a live probe." />
    <Data query={query} onRetry={refresh}>{data => <>
      {([[data.engines, 'Engines'], [data.bouncers, 'Bouncers']] as const).map(([items, label]) =>
        <Section title={label} key={label}>{items.length ? <Table columns={['Name', 'Engine', 'Version', 'Status', 'Last Heartbeat']}>
          {items.map(item => <tr key={item.Engine + ':' + item.Name}><td>{item.Name}</td>
            <td><Link className="text-link" to={'/fleet/' + encodeURIComponent(item.Engine)}>{item.Engine}</Link></td>
            <td>{item.Version || 'Not reported'}</td><td><span className={'pill ' + (item.State === 'Online' ? 'fresh' : item.State === 'Offline' ? 'stale' : 'unknown')}>{item.State}</span></td>
            <td>{item.Heartbeat ? <time dateTime={item.Heartbeat}>{new Date(item.Heartbeat).toLocaleString()}</time> : 'Not reported'}</td></tr>)}
        </Table> : <Empty>No {label.toLowerCase()} reported.</Empty>}</Section>)}
      <Section title="Feed Refresh Status"><Table columns={['Feed', 'Status', 'Last Successful Refresh (UTC)', 'Active Entries']}>{data.feeds.map(feed =>
        <tr key={feed.ID}><td><Link className="text-link" to="/blocklists">{feed.Name}</Link></td>
          <td>{!feed.Enabled ? 'Disabled' : feed.Refreshed === 'Never imported' ? 'Awaiting import' : feed.Count ? 'Entries available' : 'No active entries'}</td>
          <td>{feed.Refreshed}</td><td>{count.format(feed.Count)}</td></tr>)}</Table></Section>
    </>}</Data>
  </>;
}

function Notifications({ session }: { session: Session }) {
  const { query, refresh } = useQuery('notifications', notificationSchema);
  const action = useAction();
  function update(values: Record<string, string>) {
    void action.run(async () => {
      await send('notifications', session.csrf, values, emptySchema);
      refresh();
    }, 'Notification rules updated.');
  }
  return <Section title="Surge Notifications" hint="Send when blocked packets reach both the rule minimum and three times the baseline.">
    {action.feedback && <Feedback {...action.feedback} />}
    <Data query={query} onRetry={refresh}>{data => <>
      {data.rules?.length ? <Table columns={['Rule', 'Destination', 'Minimum packets', 'Actions']}>
        {data.rules.map(item => <tr key={item.ID}><td>{item.Name}</td><td>{item.Destination}</td><td>{count.format(item.Minimum)}</td>
          <td><Button disabled={action.pending} onClick={() => update({ operation: 'delete', id: item.ID })}>Remove</Button></td></tr>)}
      </Table> : <Empty>No notification rules configured.</Empty>}
      {Object.keys(data.destinations).length ? <form className="tool-row" onSubmit={event => {
        event.preventDefault(); update({ ...fields(event), operation: 'add' });
      }}>
        <Field label="Rule name" name="name" maxLength={100} required />
        <label className="field">Destination<select name="destination" required>
          {Object.entries(data.destinations).map(([id, kind]) => <option key={id} value={id}>{id} · {kind}</option>)}
        </select></label>
        <Field label="Minimum packets" name="minimum" type="number" min={1} max={1_000_000_000} defaultValue={50} required />
        <Button disabled={action.pending}>Add rule</Button>
      </form> : <p className="section-foot">Configure notification destinations on the server to add a rule.</p>}
    </>}</Data>
  </Section>;
}
