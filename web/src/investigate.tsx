import { useState } from 'react';
import { Activity, ArrowRight, Database, Filter, GitFork, Network, ShieldCheck } from 'lucide-react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery } from './api';
import { AlertVolume, DeliveryFlow, Origins, WorldMap } from './charts';
import { alertsSchema, overviewSchema, topologySchema } from './schema';
import type { Alert, Rank } from './schema';
import { Button, Data, Empty, Field, PageHeading, Section, Table, count, fields } from './ui';
import { preserveRange, rangeLabel } from './time';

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
    <PageHeading title="Security overview" hint="Alerts, active policy, and engine health across your workspace."
      action={<span className="live-label"><span className="status-dot" /> Control plane online</span>} />
    <Data query={query} onRetry={refresh}>{({ stats, series, range, alerts }) => <>
      <div className="signal-strip">
        <Metric label="Alerts received" value={stats.Signals} detail={rangeLabel(params)} icon={<Activity size={16} />} />
        <Metric label="Connected engines" value={stats.Watchers} detail="Provisioned watchers" icon={<Network size={16} />} />
        <Metric label="Active bans" value={stats.Blocks} detail="Manual and correlated" icon={<ShieldCheck size={16} />} />
        <Metric label="Feed entries" value={stats.Origins.Parts.find(part => part.Name === 'Feed')?.Count ?? 0} detail="Unique, after policy" icon={<Database size={16} />} />
      </div>
      <div className="split wide">
        <Section title="Alert activity" hint="Volume by scenario · drag the range track to zoom">
          {series.length ? <AlertVolume points={series} range={range} onScenario={filter} onRange={(from, to) => {
            const next = new URLSearchParams(params);
            next.set('from', String(from)); next.set('to', String(to)); setParams(next, { replace: true });
          }} /> : <Empty>No alerts in this time range.</Empty>}
        </Section>
        <Section title="Decision origins" hint="Live snapshot · not a count of blocked requests">
          <Origins parts={stats.Origins.Parts} />
          <Link className="section-foot text-link" to={{ pathname: '/decisions', search: preserveRange(params).toString() }}>Review decisions <ArrowRight size={14} aria-hidden="true" /></Link>
        </Section>
      </div>
      <div className="split map-split">
        <Section title="Source geography" hint="Country attribution from incoming reports"><WorldMap countries={stats.Map} /></Section>
        <Section title="Detection leaders" hint="Most active scenarios and networks">
          <Ranking items={stats.Scenarios} onSelect={filter} />
          <div className="section-divider" />
          <Ranking items={stats.Networks} />
        </Section>
      </div>
      <Section title="Recent signals" hint="Latest alerts received in the selected range"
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
    <PageHeading title="Alert explorer" hint="Investigate signals received from your security engines." />
    <Section title="Signals" hint={rangeLabel(params)}>
      <form className="tool-row" key={params.toString()} onSubmit={event => {
        event.preventDefault();
        const next = preserveRange(params);
        for (const [key, value] of Object.entries(fields(event))) if (value.trim()) next.set(key, value.trim());
        setParams(next);
      }}>
        <Field label="Source IP or range" name="source" defaultValue={params.get('source') ?? ''} spellCheck={false} />
        <Field label="Scenario" name="scenario" defaultValue={params.get('scenario') ?? ''} spellCheck={false} />
        <Field label="Engine" name="watcher" defaultValue={params.get('watcher') ?? ''} spellCheck={false} />
        <Button><Filter size={15} aria-hidden="true" />Filter</Button>
        <Button type="button" onClick={() => setParams(preserveRange(params))}>Clear</Button>
      </form>
      <Data query={query} onRetry={refresh}>{data => <AlertTable alerts={data.alerts} />}</Data>
    </Section>
  </>;
}

function AlertTable({ alerts }: { alerts: Alert[] }) {
  if (!alerts.length) return <Empty>No matching alerts. Try a different filter or time range.</Empty>;
  return <Table columns={['Source', 'Scenario', 'Engine', 'Received (UTC)']}>{alerts.map((alert, index) => <tr key={alert.Value + alert.Reported + index}>
    <td><code>{alert.Value}</code>{alert.Exit && <span className="pill">Tor exit</span>}</td>
    <td>{alert.Scenario}</td><td>{alert.Watcher}</td><td className="muted">{alert.Reported}</td>
  </tr>)}</Table>;
}

export function TopologyPage() {
  const { query, refresh } = useQuery('topology', topologySchema);
  const [selected, setSelected] = useState<number | null>(null);
  return <>
    <PageHeading title="Delivery topology" hint="Follow feeds and watchers through the private control plane to reported enforcement points." />
    <Data query={query} onRetry={refresh}>{({ topology }) => {
      const node = selected === null ? undefined : topology.Nodes[selected];
      return <>
        <Section title="Integration graph" hint="Select a node to inspect reported status. Connections are inferred, not live probes.">
          <div className="topology-scroll"><svg className="topology-graph" viewBox={`0 0 1060 ${topology.Height}`}
            width="1060" height={topology.Height} role="group" aria-label="Integration graph">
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
        <Section title="Distribution flow" hint="Connection counts · not traffic or blocks">
          <DeliveryFlow feeds={topology.Feeds} watchers={topology.Watchers} bouncers={topology.Bouncers} />
        </Section>
      </>;
    }}</Data>
  </>;
}
