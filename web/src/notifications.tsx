import { useState } from 'react';
import { ArrowRight } from 'lucide-react';
import { z } from 'zod';
import { send, useQuery } from './api';
import type { Session } from './api';
import { emptySchema, rows } from './schema';
import { Button, Data, Empty, Feedback, Field, PageHeading, Section, Table, fields, useAction } from './ui';

const kinds = { 'alert.new': 'New Alert', 'remediation.surge': 'Attack Surge', 'engine.offline': 'Engine Offline',
  'bouncer.offline': 'Bouncer Offline', 'feed.failure': 'Feed Refresh Failure' } as const;
const channels: Record<string, string> = { smtp: 'Email', slack: 'Slack', discord: 'Discord', webhook: 'Webhook' };
const rule = z.object({ ID: z.string(), Name: z.string(), Events: z.string(), Destinations: z.string(), Filter: z.string(), Throttle: z.number(), Minimum: z.number() });
const schema = z.object({ rules: rows(rule), destinations: z.record(z.string(), z.string()),
  history: rows(z.object({ Rule: z.string(), Destination: z.string(), Kind: z.string(), Stamp: z.number(), Status: z.string() })) });

function eventLabel(value: string) {
  return value === 'test' ? 'Test Notification' : Object.entries(kinds).find(([key]) => key === value)?.[1] ?? value;
}

export function Notifications({ session }: { session: Session }) {
  const { query, refresh } = useQuery('notifications', schema);
  const action = useAction();
  const [editing, setEditing] = useState<z.infer<typeof rule>>();
  function update(values: Record<string, string>) {
    void action.run(async () => {
      try {
        await send('notifications', session.csrf, values, emptySchema);
        if (values.operation === 'edit' || values.operation === 'delete') setEditing(undefined);
      } finally {
        refresh();
      }
    }, values.operation === 'test' ? 'Test notification sent.' : 'Notification rules updated.');
  }
  return <>
    <PageHeading title="Notification Rules" hint="Send the events you care about to your operations channels." />
    {action.feedback && <Feedback {...action.feedback} />}
    <Data query={query} onRetry={refresh}>{data => <>
      <Section title="Notification Flow"><div className="notification-flow section-foot">
        <div><strong>Triggers</strong><p>Alerts, surges, and stack health</p></div>
        <ArrowRight aria-hidden="true" />
        <div><strong>Rules</strong><p>{data.rules.length} configured</p></div>
        <ArrowRight aria-hidden="true" />
        <div><strong>Destinations</strong>{Object.entries(data.destinations).map(([id, kind]) => {
          const last = data.history.find(item => item.Destination === id)?.Status;
          return <p key={id}>{channels[kind] ?? kind} · {id} <span className="pill">{last ?? 'No delivery'}</span></p>;
        })}{!Object.keys(data.destinations).length && <p>No destinations configured</p>}</div>
      </div></Section>
      <Section title="Rules">{data.rules.length ? <Table columns={['Rule', 'Events', 'Destinations', 'Actions']}>
        {data.rules.map(item => <tr key={item.ID}><td>{item.Name}</td>
          <td>{item.Events.split(',').length} · {item.Events.split(',').map(eventLabel).join(', ')}</td><td>{item.Destinations.split(',').length}</td>
          <td><Button onClick={() => setEditing(item)}>Edit</Button> <Button disabled={action.pending}
            onClick={() => update({ operation: 'delete', id: item.ID })}>Remove</Button></td></tr>)}
      </Table> : <Empty>No notification rules configured.</Empty>}</Section>
      <Section title={editing ? 'Edit Rule' : 'New Rule'}>
        {Object.keys(data.destinations).length ? <form className="form-stack section-foot" key={editing?.ID ?? 'new'} onSubmit={event => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          update({ ...fields(event), operation: editing ? 'edit' : 'add', id: editing?.ID ?? '',
            events: form.getAll('event').join(','), destinations: form.getAll('target').join(',') });
        }}>
          <Field name="name" label="Rule name" maxLength={100} defaultValue={editing?.Name} required />
          <fieldset><legend>Events</legend><div className="tool-row">{Object.entries(kinds).map(([id, label]) => <label key={id}>
            <input type="checkbox" name="event" value={id} defaultChecked={editing?.Events.split(',').includes(id) ?? id === 'remediation.surge'} /> {label}
          </label>)}</div></fieldset>
          <fieldset><legend>Destinations</legend><div className="tool-row">{Object.entries(data.destinations).map(([id, kind]) => <label key={id}>
            <input type="checkbox" name="target" value={id} defaultChecked={editing?.Destinations.split(',').includes(id) ?? false} /> {id} · {channels[kind] ?? kind}
          </label>)}</div></fieldset>
          <Field name="filter" label="Exact engine, scenario, bouncer, or feed filter (does not apply to surges)" maxLength={128} defaultValue={editing?.Filter} />
          <Field name="throttle" label="Minimum minutes between deliveries per destination (0 = no throttle)" type="number" min={0} max={1440} defaultValue={editing?.Throttle ?? 0} required />
          <Field name="minimum" label="Minimum blocked packets for a surge" type="number" min={1} max={1_000_000_000} defaultValue={editing?.Minimum ?? 50} required />
          <div className="tool-row"><Button className="primary" disabled={action.pending}>{editing ? 'Save rule' : 'Add rule'}</Button>
            {editing && <Button type="button" onClick={() => setEditing(undefined)}>Cancel</Button>}</div>
        </form> : <Empty>Configure notification destinations on the server before creating rules.</Empty>}
      </Section>
      <Section title="Destinations">{Object.keys(data.destinations).length ? <Table columns={['Destination', 'Channel', 'Last Delivery', 'Actions']}>
        {Object.entries(data.destinations).map(([id, kind]) => <tr key={id}><td>{id}</td><td>{channels[kind] ?? kind}</td>
          <td>{data.history.find(item => item.Destination === id)?.Status ?? 'No delivery'}</td>
          <td><Button disabled={action.pending} onClick={() => update({ operation: 'test', destination: id })}>Send test</Button></td></tr>)}
      </Table> : <Empty>No destinations configured.</Empty>}</Section>
      <Section title="Delivery History">{data.history.length ? <Table columns={['When', 'Event', 'Rule', 'Destination', 'Status']}>
        {data.history.map((item, i) => <tr key={i}><td>{new Date(item.Stamp * 1000).toLocaleString()}</td><td>{eventLabel(item.Kind)}</td>
          <td>{item.Rule || 'Manual test'}</td><td>{item.Destination}</td><td>{item.Status}</td></tr>)}
      </Table> : <Empty>No deliveries recorded.</Empty>}</Section>
    </>}</Data>
  </>;
}
