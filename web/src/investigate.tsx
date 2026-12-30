import { lazy, Suspense, useState } from 'react';
import { Activity, ArrowRight, Database, Filter, GitFork, Network, Shield, ShieldCheck } from 'lucide-react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { useQuery } from './api';
import { alertGroupsSchema, alertIPSchema, alertsSchema, intelligenceSchema, overviewSchema, stackSchema, topologySchema } from './schema';
import { healthCounts } from './health';
import { CountryLabel } from './country';
import { useAlertLinks, useAlertReturn, useRestoreResults } from './alert-navigation';
import type { Alert, Rank } from './schema';
import { Button, Data, Empty, Loading, PageHeading, Section, Table, count, fields } from './ui';
import { AddressField } from './forms';
import { alertAge, preserveRange, rangedPath, rangeLabel } from './time';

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
        <Metric path="/alerts" label="Alerts received" value={stats.Signals} detail={rangeLabel(params)} icon={<Activity size={16} />} />
        <StackMetrics />
        <Metric path="/decisions" label="Active bans" value={stats.Blocks} detail="Manual and correlated" icon={<ShieldCheck size={16} />} />
        <Metric path="/blocklists" label="Feed entries" value={stats.Origins.Parts.find(part => part.Name === 'Feed')?.Count ?? 0} detail="Unique, after policy" icon={<Database size={16} />} />
      </div>
      <div className="split wide">
        <Section title="Alert Activity" hint={`${new Date(range.start * 1000).toLocaleString()} – ${new Date(range.end * 1000).toLocaleString()} · local time`}
          action={params.has('from') && <Button className="compact" onClick={() => setParams({})}>Reset to 24h</Button>}>
          {series.length ? <Suspense fallback={<Loading />}><AlertVolume points={series} range={range} onScenario={filter} onRange={(from, to) => {
            const next = new URLSearchParams(params);
            next.set('from', String(from)); next.set('to', String(to)); setParams(next);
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

function StackMetrics() {
  const { query } = useQuery('stack-health', stackSchema);
  return (['engines', 'bouncers'] as const).map(kind => {
    const counts = query.state === 'ready' ? healthCounts(query.data[kind]) : null;
    const engines = kind === 'engines';
    return <Metric key={kind} path="/stack-health" label={engines ? 'Engines online' : 'Bouncers online'}
      icon={engines ? <Network size={16} /> : <Shield size={16} />} value={counts?.online}
      detail={counts ? <><span className={counts.offline ? 'offline' : ''}>{counts.offline} offline</span> · {counts.unknown} unknown</>
        : query.state === 'error' ? 'Status unavailable' : 'Checking status…'} />;
  });
}

function Metric({ path, label, value, detail, icon }: {
  path: string; label: string; value?: number; detail: React.ReactNode; icon: React.ReactNode;
}) {
  const [params] = useSearchParams();
  return <Link className="metric" to={{ pathname: path, search: preserveRange(params).toString() }}>
    <span>{label}<span aria-hidden="true">{icon}</span></span>
    <strong>{value === undefined ? '—' : count.format(value)}</strong><small>{detail}</small>
  </Link>;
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
  const signals = params.get('view') === 'signals';
  const facets = query.state === 'ready' ? query.data.facets : undefined;
  const [showFilters, setShowFilters] = useState(false);
  const [reset, setReset] = useState(0);
  const active = ['source', 'scenario', 'watcher'].filter(key => params.has(key)).length;
  function changeView(individual: boolean) {
    const next = new URLSearchParams(params);
    next.delete('page');
    if (individual) next.set('view', 'signals'); else next.delete('view');
    setParams(next);
  }
  return <>
    <PageHeading title="Alert Explorer" hint="Investigate signals received from your security engines."
      action={<a className="button" href={'/api/console/alerts/export.csv?' + params}>Export CSV</a>} />
    <section className="section explorer" aria-label="Alert results">
      <div className="explorer-head">
        <div role="group" aria-label="Alert view" className="view-switch">
          <button type="button" aria-pressed={!signals} onClick={() => changeView(false)}>Grouped by source</button>
          <button type="button" aria-pressed={signals} onClick={() => changeView(true)}>Individual signals</button>
        </div>
        <span className="muted">{rangeLabel(params)}</span>
      </div>
      <Button className="filter-toggle" aria-expanded={showFilters} aria-controls="alert-filters" onClick={() => setShowFilters(!showFilters)}>
        <Filter size={15} aria-hidden="true" />Filters and sort{active ? ` (${active})` : ''}
      </Button>
      <form id="alert-filters" className="alert-filters" data-open={showFilters}
        key={reset + JSON.stringify(['source', 'watcher', 'scenario', 'sort'].map(key => params.get(key)))} onSubmit={event => {
        event.preventDefault();
        const next = preserveRange(params);
        if (signals) next.set('view', 'signals');
        for (const [key, value] of Object.entries(fields(event))) if (value.trim()) next.set(key, value.trim());
        setParams(next);
        setShowFilters(false);
      }}>
        <AddressField label="Source IP or range" name="source" required={false} defaultValue={params.get('source') ?? ''} />
        <Facet name="scenario" label="Scenario" values={facets?.scenario ?? []} selected={params.get('scenario') ?? ''} />
        <Facet name="watcher" label="Engine" values={facets?.machine ?? []} selected={params.get('watcher') ?? ''} />
        <label className="field">Sort<select name="sort" defaultValue={params.get('sort') ?? 'recent'}>
          <option value="recent">Newest first</option><option value="oldest">Oldest first</option><option value="scenario">Scenario</option>
        </select></label>
        <div className="heading-actions">
          <Button className="primary"><Filter size={15} aria-hidden="true" />Filter</Button>
          <Button type="button" onClick={() => {
            const next = preserveRange(params);
            if (signals) next.set('view', 'signals');
            setReset(value => value + 1);
            setParams(next);
          }}>Clear</Button>
        </div>
      </form>
      <Data query={query} onRetry={refresh}>{data => signals ? <><AlertTable alerts={data.alerts} />
        <AlertPagination page={data.page} hasNext={data.hasNext} /></> : <GroupedAlerts params={params} />}
      </Data>
    </section>
  </>;
}

function duration(seconds: number) {
  if (seconds >= 86400) return count.format(Math.floor(seconds / 86400)) + 'd';
  if (seconds >= 3600) return count.format(Math.floor(seconds / 3600)) + 'h';
  if (seconds >= 60) return count.format(Math.floor(seconds / 60)) + 'm';
  return seconds + 's';
}

function Evidence({ items }: { items: string[] }) {
  if (!items.length) return <span className="muted">—</span>;
  if (items.length === 1 && (items[0]?.length ?? 0) <= 42) return <span>{items[0]}</span>;
  return <details className="evidence"><summary>{items.length === 1 ? 'View value' : `${items.length} values`}</summary>
    {items.map((item, index) => <p key={index}>{item}</p>)}</details>;
}

const seenAt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });

function GroupedAlerts({ params }: { params: URLSearchParams }) {
  const links = useAlertLinks();
  const restore = useRestoreResults();
  const { query, refresh } = useQuery('alerts/groups?' + params, alertGroupsSchema);
  const context = query.state === 'ready' && query.data.groups.some(group => group.Context.length);
  return <Data query={query} onRetry={refresh}>{data => data.groups.length ? <>
    <Table ref={restore} layout="sources" columns={['Source', 'Activity', 'Detection and Scenarios', ...(context ? ['Alert Context'] : [])]}>{data.groups.map(group => {
      const last = new Date(group.Last * 1000);
      const country = /^[a-z]{2}$/i.test(group.Country) && group.Country;
      const drilldown = new URLSearchParams(params);
      drilldown.delete('page');
      drilldown.set('view', 'signals');
      drilldown.set('source', group.Value);
      const scenarios = group.Scenarios.map(item => <Link {...links} key={item.value} className="text-link scenario-name" to={{ pathname: '/alerts/scenario',
        search: new URLSearchParams([...preserveRange(params), ['scenario', item.value]]).toString() }}>
        {item.value}<span className="muted">×{count.format(item.count)}</span></Link>);
      const tone = group.Reputation === 'Malicious' ? 'stale' : group.Reputation === 'Allowlisted' ? 'fresh' : 'aging';
      return <tr key={group.Value}>
        <td><div className="source-title">{group.Value.includes('/') ? <code>{group.Value}</code> : <Link {...links} className="text-link"
          to={{ pathname: '/alerts/ip/' + encodeURIComponent(group.Value), search: preserveRange(params).toString() }}><code>{group.Value}</code></Link>}
          <span className={'pill ' + tone} title="Based on local policy, enabled feeds, and reported signals">{group.Reputation}</span></div>
          {country && <div><CountryLabel code={country} /></div>}
          {group.ASName && <div className="muted">{group.ASName}</div>}</td>
        <td className="tabular-nums"><strong>{alertAge(group.Last)}</strong>
          <div className="muted"><time dateTime={last.toISOString()} title={last.toLocaleString()}>{seenAt.format(last)}</time></div>
          {(group.Count > 1 || group.Started > 0) && <details className="evidence">
            <summary>{group.Count > 1 ? `Over ${duration(group.Last - group.First)}` : 'Start time'}</summary>
            <p>First seen: {new Date(group.First * 1000).toLocaleString()}</p>
            {group.Started > 0 && <p>Started: {new Date(group.Started * 1000).toLocaleString()}</p>}</details>}
          <Link className="text-link" to={{ pathname: '/alerts', search: drilldown.toString() }} onClick={event => {
            links.onClick?.(event);
            if (!event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) window.scrollTo(0, 0);
          }}>View {count.format(group.Count)} {group.Count === 1 ? 'alert' : 'alerts'}</Link></td>
        <td>{group.Kinds.filter(item => item.value !== 'Unspecified').map(item => <div className="muted" key={item.value}>{({ crowdsec: 'Log Detection', waf: 'WAF' } as Record<string, string>)[item.value] ?? item.value} ×{item.count}</div>)}
          {scenarios.slice(0, 2)}
          {scenarios.length > 2 && <details className="evidence"><summary>{scenarios.length - 2} more scenarios</summary>{scenarios.slice(2)}</details>}</td>
        {context && <td className={group.Context.length ? undefined : 'empty-context'}><span className="mobile-context">Context: </span>
          <Evidence items={group.Context.map(item => `${item.value} ×${item.count}`)} /></td>}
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
    setParams(query, { state: back.state });
    window.scrollTo(0, 0);
  }
  const back = useAlertReturn();
  return <div className="pagination section-foot">
    <Button disabled={page <= 1} onClick={() => go(page - 1)}>Previous</Button>
    <span className="muted">Page {page}</span>
    <Button disabled={!hasNext} onClick={() => go(page + 1)}>Next</Button>
  </div>;
}

export function AlertIP() {
  const back = useAlertReturn();
  const { ip } = useParams();
  const [params] = useSearchParams();
  const { query, refresh } = useQuery('alerts/ip/' + encodeURIComponent(ip ?? '') + '?' + params, alertIPSchema);
  return <>
    <PageHeading title={ip ?? 'IP Investigation'} hint="Investigate activity and active policy involving this address."
      action={<Link className="button" {...back}>Back to alerts</Link>} />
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
  const links = useAlertLinks();
  const restore = useRestoreResults();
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
  </div></details><Table ref={restore} layout="signals" columns={columns}>{alerts.map((alert, index) => <tr key={alert.Value + alert.Reported + index}>
    <td>{alert.Value.includes('/') ? <code>{alert.Value}</code> : <Link {...links} className="text-link" to={{ pathname: '/alerts/ip/' + encodeURIComponent(alert.Value), search: preserveRange(params).toString() }}><code>{alert.Value}</code></Link>}
      {alert.Exit && <span className="pill">Tor exit</span>}
      {alert.Country && <div className="muted"><CountryLabel code={alert.Country} /></div>}</td>
    {!hidden.includes('Scenario') && <td><Link {...links} className="text-link" to={{ pathname: '/alerts/scenario',
      search: new URLSearchParams([...preserveRange(params), ['scenario', alert.Scenario]]).toString() }}>{alert.Scenario}</Link></td>}
    {!hidden.includes('Engine') && <td><span className="mobile-context">Engine: </span><Link className="text-link" to={rangedPath('/fleet/' + encodeURIComponent(alert.Watcher), params)}>{alert.Watcher}</Link></td>}{!hidden.includes('Received (UTC)') && <td className="muted">{alert.Reported}<span className="mobile-context"> UTC</span></td>}
    {includeContext && <td className={alert.context ? undefined : 'empty-context'}><span className="mobile-context">Context: </span>
      <Evidence items={Object.entries(alert.context ?? {}).flatMap(([key, values]) => values.map(value => `${key}: ${value}`))} /></td>}
    <td>{alert.ID && <Link {...links} className="text-link" to={{ pathname: '/alerts/detail',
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
