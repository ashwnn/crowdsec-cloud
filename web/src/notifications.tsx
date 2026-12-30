import { useState } from 'react';
import { ArrowRight } from 'lucide-react';
import { z } from 'zod';
import { send, useQuery } from './api';
import type { Session } from './api';
import { emptySchema, rows } from './schema';
import { Button, Data, Empty, Field, PageHeading, Section, Table, useAction } from './ui';
import { Confirm, Editor } from './forms';

const kinds = { 'alert.new': 'New Alert', 'remediation.surge': 'Attack Surge', 'engine.offline': 'Engine Offline',
  'bouncer.offline': 'Bouncer Offline', 'feed.failure': 'Feed Refresh Failure' } as const;
const channels: Record<string, string> = { smtp: 'Email', slack: 'Slack', discord: 'Discord', webhook: 'Webhook' };
const rule = z.object({ ID: z.string(), Name: z.string(), Events: z.string(), Destinations: z.string(), Filter: z.string(), Throttle: z.number(), Minimum: z.number() });
const schema = z.object({ rules: rows(rule), destinations: z.record(z.string(), z.string()),
  history: rows(z.object({ Rule: z.string(), Destination: z.string(), Kind: z.string(), Stamp: z.number(), Status: z.string() })) });

function eventLabel(value: string) {
  return value === 'test' ? 'Test Notification' : Object.entries(kinds).find(([key]) => key === value)?.[1] ?? value;
}

type Delivery = z.infer<typeof schema>['history'][number];

function Status({ item }: { item: Delivery }) {
  const tone = item.Status === 'failed' ? 'stale' : item.Status === 'sent' ? 'fresh' : 'aging';
  return <span className={'pill ' + tone}>{item.Status}</span>;
}

function Timestamp({ item }: { item: Delivery }) {
  const date = new Date(item.Stamp * 1000);
  return <time dateTime={date.toISOString()}>{date.toLocaleString()}</time>;
}

function DeliveryLog({ history }: { history: Delivery[] }) {
  const [failedOnly, setFailedOnly] = useState(false);
  const failures = history.filter(item => item.Status === 'failed');
  const visible = failedOnly ? failures : history;
  return <Section title="Delivery History" hint={`${failures.length} failed out of ${history.length} recent attempts`}
    action={failures.length > 0 && <Button aria-pressed={failedOnly} onClick={() => setFailedOnly(value => !value)}>
      {failedOnly ? 'Show all' : 'Failures only'}</Button>}>
    {history.length ? <ul className="deliveries" aria-label="Recent attempts">{visible.map((item, i) =>
      <li key={i}><Status item={item} /><div><strong>{eventLabel(item.Kind)}</strong>
        <p>{item.Rule || 'Manual test'} → {item.Destination}</p></div><Timestamp item={item} /></li>)}</ul>
      : <Empty>No deliveries recorded.</Empty>}
  </Section>;
}

function RuleEditor({ editing, destinations, onSave, disabled }: {
  editing?: z.infer<typeof rule>; destinations: Record<string, string>;
  onSave: (values: Record<string, string>) => Promise<void>; disabled: boolean;
}) {
  return <Editor trigger={editing ? 'Edit' : 'Add rule'} edit={!!editing} title={editing ? 'Edit Rule' : 'New Rule'}
    hint="Choose which events to send and where to deliver them." submit={editing ? 'Save rule' : 'Add rule'}
    success="Notification rule saved." disabled={disabled} onSave={async (values, form) => {
      const events = form.getAll('event').join(','), targets = form.getAll('target').join(',');
      if (!events || !targets) throw new Error('Select at least one event and one destination.');
      await onSave({ ...values, operation: editing ? 'edit' : 'add', id: editing?.ID ?? '', events, destinations: targets });
    }}>
    <Field name="name" label="Rule name" maxLength={100} defaultValue={editing?.Name} placeholder="Gateway surge alerts" required />
    <fieldset><legend>Events</legend><div className="choice-grid">{Object.entries(kinds).map(([id, label]) => <label key={id}>
      <input type="checkbox" name="event" value={id} defaultChecked={editing?.Events.split(',').includes(id) ?? id === 'remediation.surge'} /> {label}
    </label>)}</div></fieldset>
    <fieldset><legend>Destinations</legend><div className="choice-grid">{Object.entries(destinations).map(([id, kind]) => <label key={id}>
      <input type="checkbox" name="target" value={id} defaultChecked={editing?.Destinations.split(',').includes(id) ?? false} /> {id} · {channels[kind] ?? kind}
    </label>)}</div></fieldset>
    <Field name="filter" label="Filter (optional)" hint="Exact engine, scenario, bouncer or feed. Does not apply to surges." maxLength={128} defaultValue={editing?.Filter} />
    <Field name="throttle" label="Minutes between deliveries" hint="Applies per destination. Use 0 for no limit." type="number" min={0} max={1440} defaultValue={editing?.Throttle ?? 0} required />
    <Field name="minimum" label="Minimum blocked packets for a surge" type="number" min={1} max={1_000_000_000} defaultValue={editing?.Minimum ?? 50} required />
  </Editor>;
}

export function Notifications({ session }: { session: Session }) {
  const { query, refresh } = useQuery('notifications', schema);
  const action = useAction();
  async function save(values: Record<string, string>) {
    await send('notifications', session.csrf, values, emptySchema);
    refresh();
  }
  function update(values: Record<string, string>) {
    void action.run(async () => {
      try { await save(values); } catch (error) {
        if (values.operation === 'test') refresh();
        throw error;
      }
    }, values.operation === 'test' ? 'Test notification sent.' : 'Notification rules updated.');
  }
  return <>
    <PageHeading title="Notification Rules" hint="Send the events you care about to your operations channels."
      action={query.state === 'ready' && Object.keys(query.data.destinations).length > 0 &&
        <RuleEditor destinations={query.data.destinations} onSave={save} disabled={action.pending} />} />
    <Data query={query} onRetry={refresh}>{data => <>
      <Section title="Notification Flow"><div className="notification-flow section-foot">
        <div><strong>Triggers</strong><p>Alerts, surges, and stack health</p></div>
        <ArrowRight aria-hidden="true" />
        <div><strong>Rules</strong><p>{data.rules.length} configured</p></div>
        <ArrowRight aria-hidden="true" />
        <div><strong>Destinations</strong>{Object.entries(data.destinations).map(([id, kind]) => {
          const last = data.history.find(item => item.Destination === id);
          return <div key={id}>{channels[kind] ?? kind} · {id}
            <p className="muted">{last ? <>Latest: <Status item={last} /> <Timestamp item={last} /></> : 'No recent delivery'}</p></div>;
        })}{!Object.keys(data.destinations).length && <p>No destinations configured</p>}</div>
      </div></Section>
      <Section title="Rules">{data.rules.length ? <Table columns={['Rule', 'Events', 'Destinations', 'Actions']}>
        {data.rules.map(item => <tr key={item.ID}><td>{item.Name}</td>
          <td className="tabular-nums">{item.Events.split(',').length} · {item.Events.split(',').map(eventLabel).join(', ')}</td>
          <td className="tabular-nums">{item.Destinations.split(',').length}</td>
          <td><RuleEditor editing={item} destinations={data.destinations} disabled={action.pending} onSave={save} />{' '}
            <Confirm label="Remove" subject={item.Name} hint="This rule will stop sending notifications." disabled={action.pending}
              onConfirm={() => update({ operation: 'delete', id: item.ID })} /></td></tr>)}
      </Table> : <Empty>{Object.keys(data.destinations).length ? 'No notification rules configured.' :
        'Configure notification destinations on the server before creating rules.'}</Empty>}</Section>
      <Section title="Destinations">{Object.keys(data.destinations).length ? <Table columns={['Destination', 'Channel', 'Last Delivery', 'Actions']}>
        {Object.entries(data.destinations).map(([id, kind]) => <tr key={id}><td>{id}</td><td>{channels[kind] ?? kind}</td>
          <td>{data.history.find(item => item.Destination === id)?.Status ?? 'No delivery'}</td>
          <td><Button disabled={action.pending} onClick={() => update({ operation: 'test', destination: id })}>Send test</Button></td></tr>)}
      </Table> : <Empty>No destinations configured.</Empty>}</Section>
      <DeliveryLog history={data.history} />
    </>}</Data>
  </>;
}
