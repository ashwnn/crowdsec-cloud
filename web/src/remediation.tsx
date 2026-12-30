import { useSearchParams } from 'react-router-dom';
import { z } from 'zod';
import { send, useQuery } from './api';
import type { Session } from './api';
import { emptySchema } from './schema';
import { preserveRange } from './time';
import { Button, Data, Empty, Feedback, Field, PageHeading, Section, Table, count, fields, useAction } from './ui';

const reading = z.object({ Blocked: z.number(), Baseline: z.number(), Hours: z.number() });
const totals = z.object({ Machine: z.string(), Bouncer: z.string(), Origin: z.string(), Unit: z.string(), Dropped: z.number(), Processed: z.number() });
const analytics = z.object({ totals: z.array(totals).nullable(), surge: reading, surging: z.boolean() });
const rule = z.object({ ID: z.string(), Name: z.string(), Destination: z.string(), Minimum: z.number() });
const notificationSchema = z.object({ rules: z.array(rule).nullable(), destinations: z.record(z.string(), z.string()) });

export function Remediation({ session }: { session: Session }) {
  const [params] = useSearchParams();
  const { query, refresh } = useQuery('remediation?' + preserveRange(params), analytics);
  return <>
    <PageHeading title="Remediation" hint="Traffic measured by bouncers, not inferred from decisions." />
    <Data query={query} onRetry={refresh}>{data => <>
      <Section title="Packet surge" hint="Latest completed UTC hour versus the previous 24 hours with telemetry.">
        <Table columns={['Status', 'Blocked packets', 'Baseline per hour', 'Hours reported']}>
          <tr><td className="whitespace-nowrap">{data.surge.Hours < 6 ? 'Collecting baseline' : data.surging ? 'Surge detected' : 'No surge detected'}</td>
            <td>{count.format(data.surge.Blocked)}</td><td>{count.format(Math.round(data.surge.Baseline))}</td><td>{data.surge.Hours}</td></tr>
        </Table>
      </Section>
      <Section title="Traffic by bouncer" hint="Reported windows ending in the selected time range. Processed counts may not include origin labels.">
        {data.totals?.length ? <Table columns={['Engine', 'Bouncer', 'Origin', 'Unit', 'Blocked', 'Processed']}>
          {data.totals.map(item => <tr key={JSON.stringify([item.Machine, item.Bouncer, item.Origin, item.Unit])}>
            <td className="whitespace-nowrap">{item.Machine}</td><td className="whitespace-nowrap">{item.Bouncer}</td><td>{item.Origin || 'Not reported'}</td>
            <td>{item.Unit}</td><td className="tabular-nums">{count.format(item.Dropped)}</td><td className="tabular-nums">{count.format(item.Processed)}</td></tr>)}
        </Table> : <Empty>No remediation metrics reported in this range.</Empty>}
      </Section>
    </>}</Data>
    {session.role === 'admin' && <Notifications session={session} />}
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
  return <Section title="Surge notifications" hint="Send when blocked packets reach both the rule minimum and three times the baseline.">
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
