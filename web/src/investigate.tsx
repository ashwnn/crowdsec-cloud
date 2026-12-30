import { lazy, Suspense, useState } from 'react';
import { Activity, ArrowRight, Database, Filter, GitFork, Network, ShieldCheck } from 'lucide-react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { useQuery } from './api';
import { alertGroupsSchema, alertIPSchema, alertsSchema, intelligenceSchema, overviewSchema, topologySchema } from './schema';
import type { Alert, Rank } from './schema';
import { Button, Data, Empty, Field, Loading, PageHeading, Section, Table, count, fields } from './ui';
import { preserveRange, rangeLabel } from './time';

const AlertVolume = lazy(() => import('./charts').then(m => ({ default: m.AlertVolume })));
const DeliveryFlow = lazy(() => import('./charts').then(m => ({ default: m.DeliveryFlow })));
const Origins = lazy(() => import('./charts').then(m => ({ default: m.Origins })));
const WorldMap = lazy(() => import('./charts').then(m => ({ default: m.WorldMap })));

export function Overview() {
  const [params, setParams] = useSearchParams();
  const range = preserveRange(params);
  const { query, refresh } = useQuery('overview?' + range, overviewSchema);
  const navigate = useNavigate();
  function filter(scenario: string) {
    if (scenario === '(Other scenarios)') return;
    const next = preserveRange(params);
    next.set('scenario', scenario);
    void navigate({ pathname: '/alerts', search: next.toString() });
  }
  return <>
    <PageHeading title="Security Overview" hint="Alerts, active policy, and engine health across your workspace." />
    <Data query={query} onRetry={refresh}>{({ stats, series, range, alerts }) => <>
      <div className="signal-strip">
        <Metric label="Alerts received" value={stats.Signals} detail={rangeLabel(params)} icon={<Activity size={16} />} />
        <Metric label="Connected engines" value={stats.Watchers} detail="Provisioned watchers" icon={<Network size={16} />} />
        <Metric label="Active bans" value={stats.Blocks} detail="Manual and correlated" icon={<ShieldCheck size={16} />} />
        <Metric label="Feed entries" value={stats.Origins.Parts.find(part => part.Name === 'Feed')?.Count ?? 0} detail="Unique, after policy" icon={<Database size={16} />} />
      </div>
      <div className="split wide">
        <Section title="Alert Activity" hint="Volume by scenario · drag the range track to zoom">
          {series.length ? <Suspense fallback={<Loading />}><AlertVolume points={series} range={range} onScenario={filter} onRange={(from, to) => {
            const next = new URLSearchParams(params);
            next.set('from', String(from)); next.set('to', String(to)); setParams(next, { replace: true });
          }} /></Suspense> : <Empty>No alerts in this time range.</Empty>}
        </Section>
        <Section title="Decision Origins" hint="Live snapshot · not a count of blocked requests">
          <Suspense fallback={<Loading />}><Origins parts={stats.Origins.Parts} /></Suspense>
          <Link className="section-foot text-link" to={{ pathname: '/decisions', search: preserveRange(params).toString() }}>Review decisions <ArrowRight size={14} aria-hidden="true" /></Link>
        </Section>
      </div>
      <div className="split map-split">
        <Section title="Source Geography" hint="Country attribution from incoming reports"><Suspense fallback={<Loading />}><WorldMap countries={stats.Map} /></Suspense></Section>
        <Section title="Detection Leaders" hint="Most active scenarios and networks">
          <Ranking items={stats.Scenarios} onSelect={filter} />
          <div className="section-divider" />
          <Ranking items={stats.Networks} />
        </Section>
      </div>
      <Section title="Recent Signals" hint="Latest alerts received in the selected range"
        action={<Link className="text-link" to={{ pathname: '/alerts', search: preserveRange(params).toString() }}>Explore alerts <ArrowRight size={14} aria-hidden="true" /></Link>}>
        <AlertTable alerts={alerts} />
      </Section>
    </>}</Data>
  </>;
}

function Metric({ label, value, detail, icon }: { label: string; value: number; detail: string; icon: React.ReactNode }) {
  return <div className="metric"><span>{label}<span aria-hidden="true">{icon}</span></span><strong className="tabular-nums">{count.format(value)}</strong><small>{detail}</small></div>;
}

function Ranking({ items, onSelect }: { items: Rank[]; onSelect?: (value: string) => void }) {
  return items.length ? <ul className="ranking">{items.map(item => <li key={item.Name}>
    {onSelect ? <button type="button" onClick={() => onSelect(item.Name)} title={item.Name}>{item.Name}</button> : <span>{item.Name}</span>}
    <svg width="80" height="4" viewBox="0 0 100 4" aria-hidden="true"><rect width="100" height="4" rx="2" /><rect width={item.Width} height="4" rx="2" /></svg>
    <strong>{count.format(item.Count)}</strong>
  </li>)}</ul> : <p className="muted section-foot">No reported data.</p>;
}

export function Alerts() {
  const [params, setParams] = useSearchParams();
  const { query, refresh } = useQuery('alerts?' + params, alertsSchema);
  return <>
    <PageHeading title="Alert Explorer" hint="Investigate signals received from your security engines."
      action={<a className="button" href={'/api/console/alerts/export.csv?' + params}>Export CSV</a>} />
    <Section title="Signals" hint={rangeLabel(params)}>
      <Data query={query} onRetry={refresh}>{data => <>
      <form className="tool-row" key={params.toString()} onSubmit={event => {
        event.preventDefault();
        const next = preserveRange(params);
        for (const [key, value] of Object.entries(fields(event))) if (value.trim()) next.set(key, value.trim());
        setParams(next);
      }}>
        <Field label="Source IP or range" name="source" defaultValue={params.get('source') ?? ''} spellCheck={false} />
        <Facet name="scenario" label="Scenario" values={data.facets.scenario} selected={params.get('scenario') ?? ''} />
        <Facet name="watcher" label="Engine" values={data.facets.machine} selected={params.get('watcher') ?? ''} />
        <label className="field">View<select name="view" defaultValue={params.get('view') ?? ''}>
          <option value="">Grouped by source</option><option value="signals">Individual signals</option>
        </select></label>
        <label className="field">Sort<select name="sort" defaultValue={params.get('sort') ?? 'recent'}>
          <option value="recent">Newest first</option><option value="oldest">Oldest first</option><option value="scenario">Scenario</option>
        </select></label>
        <Button><Filter size={15} aria-hidden="true" />Filter</Button>
        <Button type="button" onClick={() => setParams(preserveRange(params))}>Clear</Button>
      </form>
      {params.get('view') === 'signals' ? <><AlertTable alerts={data.alerts} />
        <AlertPagination page={data.page} hasNext={data.hasNext} /></> : <GroupedAlerts params={params} />}
      </>}</Data>
    </Section>
  </>;
}

const relativeTime = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
const countryNames = new Intl.DisplayNames(undefined, { type: 'region' });

function duration(seconds: number) {
  if (seconds >= 86400) return count.format(Math.floor(seconds / 86400)) + 'd';
  if (seconds >= 3600) return count.format(Math.floor(seconds / 3600)) + 'h';
  if (seconds >= 60) return count.format(Math.floor(seconds / 60)) + 'm';
  return seconds + 's';
}

function GroupedAlerts({ params }: { params: URLSearchParams }) {
  const { query, refresh } = useQuery('alerts/groups?' + params, alertGroupsSchema);
  return <Data query={query} onRetry={refresh}>{data => data.groups.length ? <>
    <Table columns={['Last Alert', 'Source', 'Detection and Scenarios', 'Alert Context']}>{data.groups.map(group => {
      const last = new Date(group.Last * 1000);
      const code = group.Country.toUpperCase();
      const country = /^[A-Z]{2}$/.test(code) ? String.fromCodePoint(...Array.from(code, ch => 0x1f1e6 + ch.charCodeAt(0) - 65)) +
        ' ' + (countryNames.of(code) ?? code) : '';
      const drilldown = new URLSearchParams(params);
      drilldown.delete('page');
      drilldown.set('view', 'signals');
      drilldown.set('source', group.Value);
      return <tr key={group.Value}>
        <td><strong>{relativeTime.format(Math.min(0, Math.round((last.getTime() - Date.now()) / 60000)), 'minute')}</strong>
          <div className="muted"><time dateTime={last.toISOString()}>{last.toLocaleString()}</time></div>
          <div>{count.format(group.Count)} {group.Count === 1 ? 'alert' : 'alerts'} over {duration(group.Last - group.First)}</div>
          <div className="muted">Started: {group.Started ? new Date(group.Started * 1000).toLocaleString() : 'Not reported'}</div></td>
        <td><code>{group.Value}</code> <span className="pill" title="Based on local policy, enabled feeds, and reported signals">{group.Reputation}</span>
          {(country || group.ASName) && <div className="muted">{[country, group.ASName].filter(Boolean).join(' · ')}</div>}
          <Link className="text-link" to={{ pathname: '/alerts', search: drilldown.toString() }}>View {count.format(group.Count)} {group.Count === 1 ? 'alert' : 'alerts'}</Link></td>
        <td>{group.Kinds.map(item => <div key={item.value}>{({ crowdsec: 'Log Detection', waf: 'WAF' } as Record<string, string>)[item.value] ?? item.value} ×{item.count}</div>)}
          {group.Scenarios.map(item => <Link key={item.value} className="pill text-link" to={{ pathname: '/alerts/scenario',
            search: new URLSearchParams([...preserveRange(params), ['scenario', item.value]]).toString() }}>{item.value} ×{item.count}</Link>)}</td>
        <td>{group.Context.length ? group.Context.map(item => <span className="pill" key={item.value}>{item.value} ×{item.count}</span>) : <span className="muted">None reported</span>}</td>
      </tr>;
    })}</Table>
    <AlertPagination page={data.page} hasNext={data.hasNext} />
  </> : <Empty>No matching alerts. Try a different filter or time range.</Empty>}</Data>;
}

function Facet({ name, label, values, selected }: { name: string; label: string; values: { value: string; count: number }[]; selected: string }) {
  return <label className="field">{label}<select name={name} defaultValue={selected}>
    <option value="">All</option>
    {selected && !values.some(item => item.value === selected) && <option>{selected}</option>}
    {values.map(item => <option key={item.value} value={item.value}>{item.value} ({item.count})</option>)}
  </select></label>;
}

function AlertPagination({ page, hasNext }: { page: number; hasNext: boolean }) {
  const [params, setParams] = useSearchParams();
  function go(next: number) {
    const query = new URLSearchParams(params);
    query.set('page', String(next));
    setParams(query);
  }
  return <div className="pagination section-foot">
    <Button disabled={page <= 1} onClick={() => go(page - 1)}>Previous</Button>
    <span className="muted">Page {page}</span>
    <Button disabled={!hasNext} onClick={() => go(page + 1)}>Next</Button>
  </div>;
}

export function AlertIP() {
  const { ip } = useParams();
  const [params] = useSearchParams();
  const { query, refresh } = useQuery('alerts/ip/' + encodeURIComponent(ip ?? '') + '?' + params, alertIPSchema);
  return <>
    <PageHeading title={ip ?? 'IP Investigation'} hint="Investigate activity and active policy involving this address."
      action={<Link className="button" to={{ pathname: '/alerts', search: preserveRange(params).toString() }}>Back to alerts</Link>} />
    {ip && <IPIntelligence ip={ip} />}
    <Data query={query} onRetry={refresh}>{data => <>
      <Section title="Feed Membership" hint="Enabled feeds with a matching address or range.">
        {data.feeds.length ? <ul className="section-foot">{data.feeds.map(feed => <li key={feed}>{feed === 'tor-exits' ? 'Tor exit' : feed}</li>)}</ul> : <Empty>No active feed matches.</Empty>}
      </Section>
      <Section title="Active Decisions">
        {data.decisions.length ? <Table columns={['Target', 'Origin', 'Expiry (UTC)']}>{data.decisions.map(item =>
          <tr key={item.Value}><td>{item.Value}</td><td>{item.Reason}</td><td>{item.Expiry}</td></tr>)}</Table> : <Empty>No active bans covering this address.</Empty>}
      </Section>
      <Section title="Scenarios and Engines" hint={rangeLabel(params)}>
        <div className="section-foot"><p>Scenarios: {data.facets.scenario.map(item => `${item.value} (${item.count})`).join(', ') || 'None'}</p>
          <p>Engines: {data.facets.machine.map(item => `${item.value} (${item.count})`).join(', ') || 'None'}</p></div>
      </Section>
      <Section title="Timeline"><AlertTable alerts={data.alerts} /><AlertPagination page={data.page} hasNext={data.hasNext} /></Section>
    </>}</Data>
  </>;
}

function IPIntelligence({ ip }: { ip: string }) {
  const { query, refresh } = useQuery('intelligence/ip/' + encodeURIComponent(ip), intelligenceSchema);
  return <Section title="IP Intelligence" hint="Local observations from the last seven days. No match does not mean an address is safe.">
    <Data query={query} onRetry={refresh}>{data => <div className="section-foot">
      <p>Local alerts: {count.format(data.alertCount)} · Reporting engines: {count.format(data.engineCount)}</p>
      {data.lastAlert && <p>Last local alert: <time dateTime={data.lastAlert}>{new Date(data.lastAlert).toLocaleString()}</time></p>}
      {data.sources.map(source => <p key={source.name}><a className="text-link" href={source.terms}>{source.name}</a> ({source.license}): {source.status}
        {source.detail && <> · {source.detail}</>}
        {source.fetchedAt && <> · Downloaded <time dateTime={source.fetchedAt}>{new Date(source.fetchedAt).toLocaleString()}</time></>}
      </p>)}
    </div>}</Data>
  </Section>;
}

function AlertTable({ alerts }: { alerts: Alert[] }) {
  const [params] = useSearchParams();
  const [hidden, setHidden] = useState<string[]>([]);
  const includeContext = alerts.some(alert => alert.context) && !hidden.includes('Context');
  if (!alerts.length) return <Empty>No matching alerts. Try a different filter or time range.</Empty>;
  const optional = ['Scenario', 'Engine', 'Received (UTC)', ...(alerts.some(alert => alert.context) ? ['Context'] : [])];
  const columns = ['Source', ...optional.filter(column => column !== 'Context' && !hidden.includes(column))];
  if (includeContext) columns.push('Context');
  columns.push('Details');
  return <><details className="section-foot"><summary>Columns</summary><div className="tool-row">
    {optional.map(column => <label key={column}><input type="checkbox" checked={!hidden.includes(column)} onChange={event => {
      const checked = event.currentTarget.checked;
      setHidden(current => checked ? current.filter(item => item !== column) : [...current, column]);
    }} /> {column}</label>)}
  </div></details><Table columns={columns}>{alerts.map((alert, index) => <tr key={alert.Value + alert.Reported + index}>
    <td>{alert.Value.includes('/') ? <code>{alert.Value}</code> : <Link className="text-link" to={{ pathname: '/alerts/ip/' + encodeURIComponent(alert.Value), search: preserveRange(params).toString() }}><code>{alert.Value}</code></Link>}
      {alert.Exit && <span className="pill">Tor exit</span>}</td>
    {!hidden.includes('Scenario') && <td><Link className="text-link" to={{ pathname: '/alerts/scenario',
      search: new URLSearchParams([...preserveRange(params), ['scenario', alert.Scenario]]).toString() }}>{alert.Scenario}</Link></td>}
    {!hidden.includes('Engine') && <td>{alert.Watcher}</td>}{!hidden.includes('Received (UTC)') && <td className="muted">{alert.Reported}</td>}
    {includeContext && <td>{Object.entries(alert.context ?? {}).map(([key, values]) => <div key={key}>{key}: {values.join(', ')}</div>)}</td>}
    <td>{alert.ID && <Link className="text-link" to={{ pathname: '/alerts/detail',
      search: new URLSearchParams([...preserveRange(params), ['machine', alert.Watcher], ['id', alert.ID]]).toString() }}>View alert</Link>}</td>
  </tr>)}</Table></>;
}

export function TopologyPage() {
  const { query, refresh } = useQuery('topology', topologySchema);
  const [selected, setSelected] = useState<number | null>(null);
  return <>
    <PageHeading title="Delivery Topology" hint="Follow feeds and watchers through the private control plane to reported enforcement points." />
    <Data query={query} onRetry={refresh}>{({ topology }) => {
      const node = selected === null ? undefined : topology.Nodes[selected];
      return <>
        <Section title="Integration Graph" hint="Select a node to inspect reported status. Connections are inferred, not live probes.">
          <div className="topology-scroll"><svg className="topology-graph" viewBox={`0 0 1060 ${topology.Height}`}
            width="1060" height={topology.Height} role="group" aria-label="Integration Graph">
            {topology.Edges.map((edge, index) => <path key={index} d={edge} />)}
            {topology.Nodes.map((item, index) => <g key={index} className={`node ${index === selected ? 'is-selected' : ''}`}
              role="button" tabIndex={0} aria-label={item.Name} aria-pressed={index === selected} transform={`translate(${item.X} ${item.Y})`}
              onClick={() => setSelected(index)} onKeyDown={event => {
                if (event.key === ' ' || event.key === 'Enter') { event.preventDefault(); setSelected(index); }
              }}>
              <title>{item.Name} · {item.Detail}</title><rect width={item.Wide ? 300 : 190} height="48" rx="8" />
              <circle className={'status-' + item.Status} cx="16" cy="17" r="4" /><text x="28" y="21">{item.Label}</text>
              <text x="16" y="38" className="node-detail">{item.Detail}</text>
            </g>)}
          </svg></div>
          <div className="section-foot flex gap-2 items-center" aria-live="polite"><GitFork size={15} aria-hidden="true" />
            {node ? <><strong>{node.Name}</strong><span className="muted">{node.Detail}</span></> : <span className="muted">Select any node to see details.</span>}</div>
        </Section>
        <Section title="Distribution Flow" hint="Connection counts · not traffic or blocks">
          <Suspense fallback={<Loading />}><DeliveryFlow feeds={topology.Feeds} watchers={topology.Watchers} bouncers={topology.Bouncers} /></Suspense>
        </Section>
      </>;
    }}</Data>
  </>;
}
