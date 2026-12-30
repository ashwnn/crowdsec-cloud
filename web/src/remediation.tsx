import { lazy, Suspense, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { z } from 'zod';
import { useQuery } from './api';
import { stackSchema } from './schema';
import { healthOrder } from './health';
import { periods, preserveRange, rangedPath, withPeriod } from './time';
import { Button, Data, Empty, Loading, PageHeading, Section, Table, count } from './ui';
import { comparison, labels, quantity, rank, share, summarize, trafficSchema, units } from './traffic';
import type { Traffic, Unit } from './traffic';
import { RefreshCw } from 'lucide-react';

const reading = z.object({ Blocked: z.number(), Baseline: z.number(), Hours: z.number() });
const analytics = z.object({ surge: reading, surging: z.boolean() });
const TrafficBars = lazy(() => import('./charts').then(m => ({ default: m.TrafficBars })));
const DailyBars = lazy(() => import('./charts').then(m => ({ default: m.DailyBars })));
const date = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC', hourCycle: 'h23' });
type Summary = ReturnType<typeof summarize>;

export function Remediation() {
  const [params, setParams] = useSearchParams();
  const scope = preserveRange(params);
  const machine = params.get('machine') ?? '', tag = params.get('tag') ?? '';
  if (machine) scope.set('machine', machine);
  if (tag) scope.set('tag', tag);
  const { query, refresh } = useQuery('remediation?' + scope, trafficSchema);
  const stack = useQuery('stack-health', stackSchema);
  const engines = stack.query.state === 'ready' ? stack.query.data.engines : [];
  const tags = query.state === 'ready' ? query.data.tags : [];
  function refreshRange() {
    const seconds = Number(params.get('to')) - Number(params.get('from'));
    const now = Math.floor(Date.now() / 1000);
    if (now !== Number(params.get('to')) && periods.some(p => p.seconds === seconds)) {
      setParams(withPeriod(params, seconds, now), { replace: true });
    } else refresh();
  }
  function filter(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value); else next.delete(key);
    setParams(next);
  }
  return <>
    <PageHeading title="Remediation Metrics" hint="Traffic dropped by your bouncers, compared with the previous period."
      action={<Button disabled={query.state === 'pending'} onClick={refreshRange}><RefreshCw size={15} aria-hidden="true" />Refresh</Button>} />
    <div className="traffic-filters">
      <label className="field">Engine<select value={machine} onChange={e => filter('machine', e.target.value)}>
        <option value="">All engines</option>
        {machine && !engines.some(item => item.Engine === machine) && <option>{machine}</option>}
        {engines.map(item => <option key={item.Engine} value={item.Engine}>{item.Name || item.Engine}</option>)}
      </select></label>
      <label className="field">Engine tag<select value={tag} onChange={e => filter('tag', e.target.value)}>
        <option value="">All tags</option>
        {[...new Set([tag, ...tags])].filter(Boolean).map(value => <option key={value}>{value}</option>)}
      </select></label>
      {(machine || tag) && <Button onClick={() => {
        const next = new URLSearchParams(params);
        next.delete('tag'); next.delete('machine'); setParams(next);
      }}>Clear filters</Button>}
      {query.state === 'ready' && <span className="muted">{date.formatRange(query.data.range.start * 1000, query.data.range.end * 1000)} UTC</span>}
    </div>
    <Data query={query} onRetry={refresh}>{data => {
      const summaries = units.map(unit => summarize(data, unit, params.get('estimate') === '1'));
      const selected = summaries.find(s => s.unit === params.get('unit')) ?? summaries.find(s => s.points.length) ?? summaries[0];
      if (!selected) return null;
      const packets = summaries.find(s => s.unit === 'packet' && s.points.length);
      const requests = summaries.find(s => s.unit === 'request' && s.points.length);
      const scopeLabel = tag || machine ? 'Clear the filters or try a longer range.' : 'Check Stack Health or try a longer range.';
      return <>
        {!data.trend.length ? <Section title="No Bouncer Reports"><Empty>{scopeLabel}
          <Link to={rangedPath('/stack-health', params)} className="text-link">Check stack health</Link></Empty></Section> : <>
          <div className="traffic-units" role="group" aria-label="Dropped traffic">
            {summaries.map(s => <button type="button" key={s.unit} aria-pressed={selected === s}
              onClick={() => filter('unit', s.unit)}>
              <span>{labels[s.unit]} dropped</span>
              <strong title={s.points.length ? count.format(s.dropped) : undefined}>{s.points.length ? quantity(s.dropped, s.unit) : '—'}</strong>
              <small>{s.estimated && 'Est. · '}{s.points.length ? comparison(s.dropped, s.previous) : 'Not reported'}</small>
            </button>)}
          </div>
          {selected.unit === 'byte' && packets && !data.trend.some(p => p.Label === 'byte') &&
            <label className="estimate-toggle"><input type="checkbox" checked={selected.estimated}
              onChange={e => filter('estimate', e.target.checked ? '1' : '')} /> Estimate bytes at 512 B per dropped packet</label>}
          {selected.points.length ? <TrafficBreakdown summary={selected} data={data} /> :
            <Section title={labels[selected.unit] + ' Dropped'}><Empty>No {selected.unit} counters reported. Select another unit or time range.</Empty></Section>}
        </>}
        <Behaviors data={data} />
        <Savings source={requests ?? packets} />
      </>;
    }}</Data>
  </>;
}

function TrafficBreakdown({ summary, data }: { summary: Summary; data: Traffic }) {
  const [params] = useSearchParams();
  const { unit, previous, origins, dropped, bouncers, estimated } = summary;
  const label = (estimated ? 'Estimated ' : '') + labels[unit] + ' Dropped';
  const interval = { 300: '5-minute', 3600: 'Hourly', 86400: 'Daily' }[data.range.step];
  return <>
    {data.truncated && <p className="notice error">The breakdown is limited to 1,000 records. Filter by engine to see more.</p>}
    <div className="split traffic-split">
      <Section title={label} hint={`${interval} totals (UTC) · ${previous === undefined ? 'No previous baseline' : 'Previous period: ' + quantity(previous, unit)}`}>
        <Suspense fallback={<Loading />}><TrafficBars range={data.range} points={summary.points} label={label} unit={unit} /></Suspense>
      </Section>
      <Section title="Blocklists and Origins" hint={`Share of ${estimated ? 'estimated ' : ''}dropped ${labels[unit].toLowerCase()}`}>
        {origins.length ? <Ranks entries={origins} total={dropped} unit={unit} /> : <Empty>No drops attributed to these reports.</Empty>}
      </Section>
    </div>
    <Section title="Traffic by Bouncer" hint={`${estimated ? 'Estimated bytes' : labels[unit]} across all origins. Select an engine to inspect its configuration.`}>
      <Table columns={['Bouncer', 'Engine', 'Dropped', 'Processed']} layout="bouncers">
        {bouncers.map(item => <tr key={JSON.stringify([item.machine, item.name])}>
          <td><strong>{item.name}</strong>{item.sources.length > 0 && <details className="muted">
            <summary className="cursor-pointer">Drops by origin</summary>
            {item.sources.map(source => <div key={source}>{source}</div>)}</details>}</td>
          <td><Link className="text-link" to={rangedPath('/fleet/' + encodeURIComponent(item.machine), params)}>{item.machine}</Link></td>
          <td className="tabular-nums"><span className="mobile-context">Dropped: </span>{quantity(item.dropped, unit)}</td>
          <td className="tabular-nums"><span className="mobile-context">Processed: </span>{quantity(item.processed, unit)}</td>
        </tr>)}
      </Table>
    </Section>
  </>;
}

function Ranks({ entries, total, unit }: { entries: [string, number][]; total: number; unit: Unit }) {
  const [expanded, setExpanded] = useState(false);
  return <div className="traffic-ranks">
    {entries.slice(0, expanded ? entries.length : 5).map(([name, value]) => <div key={name}>
      <span>{name}</span><strong>{quantity(value, unit)}</strong><span className="muted">{share.format(value / total)}</span>
      <progress aria-hidden="true" value={value} max={total} />
    </div>)}
    {entries.length > 5 && <Button aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
      {expanded ? 'Show fewer' : `Show all ${entries.length}`}</Button>}
  </div>;
}

function Behaviors({ data }: { data: Traffic }) {
  const entries = rank(data.intents);
  const total = entries.reduce((sum, [, n]) => sum + n, 0);
  return <Section title="Attack Behavior" hint="Estimated from alert scenarios. Signals are not a count of blocked requests.">
    {entries.length ? <div className="split traffic-split">
      <Suspense fallback={<Loading />}><DailyBars points={data.intents} label="Daily signals by attack behavior" /></Suspense>
      <Ranks entries={entries} total={total} unit="request" />
    </div> : <Empty>No signals reported in this range.</Empty>}
  </Section>;
}

function Savings({ source }: { source?: Summary }) {
  if (!source) return null;
  return <details className="section estimates">
    <summary>Projected Resources Saved <span className="pill">Estimate</span></summary>
    <p className="muted">Assumes 1 KiB of outgoing traffic and one 160-byte log line per dropped {source.unit}. These are not measured savings.</p>
    <dl>{[['Outgoing traffic', quantity(source.dropped * 1024, 'byte')], ['Log lines', count.format(source.dropped)],
      ['Log storage', quantity(source.dropped * 160, 'byte')]].map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl>
  </details>;
}

export function AttackSurges() {
  const [params] = useSearchParams();
  const { query, refresh } = useQuery('remediation', analytics);
  return <><PageHeading title="Attack Surges" hint="Compare the latest completed UTC hour with the preceding 24 hours of reported telemetry." />
    <Data query={query} onRetry={refresh}>{data => <Section title="Packet Surge" hint="A surge requires at least six reporting hours, 50 dropped packets and three times the baseline.">
      <Table columns={['Status', 'Blocked Packets', 'Baseline per Hour', 'Hours Reported']}>
        <tr><td>{data.surge.Hours < 6 ? 'Collecting baseline' : data.surging ? 'Surge detected' : 'No surge detected'}</td>
          <td>{count.format(data.surge.Blocked)}</td><td>{count.format(Math.round(data.surge.Baseline))}</td><td>{data.surge.Hours}</td></tr>
      </Table>
    </Section>}</Data>
    <Link className="button" to={rangedPath('/remediation', params)}>View remediation metrics</Link>
  </>;
}

export function StackHealth() {
  const [params] = useSearchParams();
  const { query, refresh } = useQuery('stack-health', stackSchema);
  return <><PageHeading title="Stack Health" hint="Offline means no heartbeat for 90 minutes. Unknown means no heartbeat recorded."
    action={<Button disabled={query.state === 'pending'} onClick={refresh}>Refresh status</Button>} />
    <Data query={query} onRetry={refresh}>{data => <>
      {([[data.engines, 'Engines'], [data.bouncers, 'Bouncers']] as const).map(([items, label]) =>
        <Section title={label} key={label}>{items.length ? <Table columns={['Status', 'Name', 'Last Heartbeat', 'Version', 'Engine']}>
          {[...items].sort(healthOrder).map(item => <tr key={item.Engine + ':' + item.Name}>
            <td><span className={'pill ' + (item.State === 'Online' ? 'fresh' : item.State === 'Offline' ? 'stale' : 'unknown')}>{item.State}</span></td>
            <td><Link className="text-link" to={rangedPath('/fleet/' + encodeURIComponent(item.Engine), params)}>{item.Name}</Link></td>
            <td>{item.Heartbeat ? <time dateTime={item.Heartbeat}>{new Date(item.Heartbeat).toLocaleString()}</time> : 'Not reported'}</td>
            <td>{item.Version || 'Not reported'}</td><td>{item.Engine}</td></tr>)}
        </Table> : <Empty>No {label.toLowerCase()} reported.</Empty>}</Section>)}
      <Section title="Feed Refresh Status"><Table columns={['Feed', 'Status', 'Last Successful Refresh (UTC)', 'Active Entries']}>{data.feeds.map(feed =>
        <tr key={feed.ID}><td><Link className="text-link" to={rangedPath('/blocklists', params, { feed: feed.ID })}>{feed.Name}</Link></td>
          <td>{!feed.Enabled ? 'Disabled' : feed.Refreshed === 'Never imported' ? 'Awaiting import' : feed.Count ? 'Entries available' : 'No active entries'}</td>
          <td>{feed.Refreshed}</td><td>{count.format(feed.Count)}</td></tr>)}</Table></Section>
    </>}</Data>
  </>;
}
