import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from './api';
import { alertDetailSchema, scenarioDetailSchema } from './schema';
import { rangeLabel } from './time';
import { useAlertReturn } from './alert-navigation';
import { CountryLabel } from './country';
import { Data, Empty, PageHeading, Section, Table } from './ui';

export function AlertDetail() {
  const back = useAlertReturn();
  const [params] = useSearchParams();
  const { query, refresh } = useQuery('alerts/detail?' + params, alertDetailSchema);
  return <><PageHeading title="Alert Detail" hint="Evidence reported by the engine. Fields not sent by the engine are omitted."
    action={<Link className="button" {...back}>Back to alerts</Link>} />
    <Data query={query} onRetry={refresh}>{data => {
      const e = data.evidence;
      const metadata: [string, React.ReactNode][] = [
        ['Alert ID', data.id], ['Scenario', data.scenario], ['Scenario version', e.scenario_version], ['Scenario hash', e.scenario_hash],
        ['Scenario trust', e.scenario_trust], ['Kind', e.kind], ['Engine', data.machine], ['Latest engine version', data.version],
        ['Source', data.value], ['Scope', e.Scope], ['IP', e.IP], ['Range', e.Range], ['Country', data.country && <CountryLabel code={data.country} />],
        ['ASN', data.asn || undefined], ['AS name', e.ASName], ['Events', e.events_count], ['Capacity', e.capacity],
        ['Leakspeed', e.leakspeed], ['Simulated', e.simulated === undefined ? undefined : e.simulated ? 'Yes' : 'No'],
      ];
      return <>
        <Section title="Signal Evidence"><Table columns={['Field', 'Value']}>{metadata.filter(([, value]) => value !== '' && value !== undefined)
          .map(([label, value]) => <tr key={label}><th scope="row">{label}</th><td>{value}</td></tr>)}</Table></Section>
        {e.labels && Object.keys(e.labels).length > 0 && <Section title="Engine Labels"><Table columns={['Label', 'Value']}>
          {Object.entries(e.labels).map(([key, value]) => <tr key={key}><td>{key}</td><td>{value}</td></tr>)}</Table></Section>}
        <Section title="Alert Timeline"><Table columns={['Milestone', 'Time']}>{[
          ['Started', e.start_at], ['Stopped', e.stop_at], ['Created by engine', e.created_at], ['Received by control plane', data.received],
        ].filter(([, stamp]) => stamp).map(([label, stamp]) => <tr key={label}><td>{label}</td><td>{stamp}</td></tr>)}</Table></Section>
        <Section title="Reported Decisions">{e.decisions?.length ? <Table columns={['Type', 'Origin', 'Scope', 'Value', 'Duration', 'Scenario']}>
          {e.decisions.map((d, i) => <tr key={i}><td>{d.type}</td><td>{d.origin}</td><td>{d.scope}</td><td>{d.value}</td><td>{d.duration}</td><td>{d.scenario}</td></tr>)}</Table> :
          <Empty>The engine did not report decisions with this alert.</Empty>}</Section>
        <Section title="Opt-In Context">{Object.keys(data.context).length ? <Table columns={['Key', 'Value']}>
          {Object.entries(data.context).map(([key, values]) => <tr key={key}><td>{key}</td><td>{values.join(', ')}</td></tr>)}</Table> :
          <Empty>No allowlisted context was reported.</Empty>}</Section>
        <Section title="Related Alerts" hint="Up to ten nearby signals for overlapping sources."><Table columns={['Source', 'Scenario', 'Engine', 'Received (UTC)']}>
          {data.related.filter(item => item.ID !== data.id || item.Watcher !== data.machine).slice(0, 10).map(item => <tr key={item.Watcher + ':' + item.ID}>
            <td><Link className="text-link" state={back.state} to={{ search: new URLSearchParams({ ...Object.fromEntries(params), machine: item.Watcher, id: item.ID ?? '' }).toString() }}>{item.Value}</Link></td>
            <td>{item.Scenario}</td><td>{item.Watcher}</td><td>{item.Reported}</td>
          </tr>)}</Table></Section>
      </>;
    }}</Data></>;
}

export function ScenarioDetail() {
  const back = useAlertReturn();
  const [params] = useSearchParams();
  const { query, refresh } = useQuery('alerts/scenario?' + params, scenarioDetailSchema);
  return <><PageHeading title={params.get('scenario') ?? 'Scenario Detail'} hint={rangeLabel(params)}
    action={<div className="heading-actions"><Link className="button" {...back}>Back to alerts</Link>
      <Link className="button" to={{ pathname: '/alerts', search: params.toString() }}>View matching alerts</Link></div>} />
    <Data query={query} onRetry={refresh}>{data => <>
      <Section title="Hit Trend">{data.trend.length ? <Table columns={['Bucket (UTC)', 'Signals']}>{data.trend.map(bucket =>
        <tr key={bucket.timestamp}><td>{new Date(bucket.timestamp * 1000).toISOString()}</td><td>{bucket.count}</td></tr>)}</Table> :
        <Empty>No signals in this time range.</Empty>}</Section>
      {([[data.sources, 'Top Sources'], [data.engines, 'Top Engines']] as const).map(([items, title]) =>
        <Section key={title} title={title}><Table columns={['Value', 'Signals']}>{items.map(item =>
          <tr key={item.value}><td>{item.value}</td><td>{item.count}</td></tr>)}</Table></Section>)}
    </>}</Data></>;
}
