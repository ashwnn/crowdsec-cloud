import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { z } from 'zod';
import { send, useQuery } from './api';
import type { Session } from './api';
import { engineSchema, feedSchema } from './schema';
import { Button, Data, Empty, Feedback, Field, PageHeading, Section, Table, fields, useAction } from './ui';

const changeSchema = z.object({ credentials: z.string().optional() });

export function EngineDetail({ session }: { session: Session }) {
  const { id } = useParams();
  const endpoint = 'fleet/' + encodeURIComponent(id ?? '');
  const { query, refresh } = useQuery(endpoint, engineSchema);
  const feeds = useQuery('feeds', feedSchema);
  const navigate = useNavigate();
  const action = useAction();
  const [credentials, setCredentials] = useState('');
  const admin = session.role === 'admin';
  function update(operation: string, values: Record<string, string> = {}) {
    void action.run(async () => {
      const result = await send(endpoint, session.csrf, { ...values, operation }, changeSchema);
      if (operation === 'delete') {
        await navigate('/fleet');
      } else {
        setCredentials(result.credentials ?? '');
        refresh();
      }
    }, operation === 'rotate' ? 'Credentials rotated. Copy them now.' : 'Engine updated.');
  }
  return <>
    <PageHeading title={query.state === 'ready' ? query.data.name || query.data.id : id ?? 'Engine details'}
      hint="Engine health, identity, and targeted private policy." action={<Link className="button" to="/fleet">Back to fleet</Link>} />
    {action.feedback && <Feedback {...action.feedback} />}
    {credentials && <div className="secret-panel"><h3>New online API credentials</h3>
      <p>Replace the credentials on this engine and restart CrowdSec. This value is not shown again after you leave this page.</p>
      <pre>{credentials}</pre><Button onClick={() => setCredentials('')}>Dismiss</Button></div>}
    <Data query={query} onRetry={refresh}>{data => <>
      <Section title="Engine status"><Table columns={['Machine ID', 'State', 'Telemetry', 'Version', 'Last seen (UTC)', 'Tags']}>
        <tr><td><code>{data.id}</code></td><td>{data.state}</td><td>{data.health}</td><td>{data.version || 'Not reported'}</td>
          <td>{data.lastSeen || 'Never'}</td><td>{data.tags.join(', ') || 'None'}</td></tr>
      </Table></Section>
      {admin && <Section title="Engine identity">
        <form className="tool-row" onSubmit={event => { event.preventDefault(); update('edit', fields(event)); }}>
          <Field label="Display name" name="name" defaultValue={data.name} maxLength={100} />
          <Field label="Tags (comma separated)" name="tags" defaultValue={data.tags.join(', ')} />
          <Button disabled={action.pending}>Save identity</Button>
        </form>
      </Section>}
      <Section title="Targeted bans" hint="Apply a decision to this engine only, or to all engines carrying a selected tag.">
        {data.bans.length ? <Table columns={['Address', 'Target', 'Reason', 'Expires (UTC)', ...(admin ? ['Actions'] : [])]}>
          {data.bans.map(item => <tr key={item.Target + item.Value}><td><code>{item.Value}</code></td><td>{item.Target}</td>
            <td>{item.Reason}</td><td>{item.Expiry}</td>{admin && <td><Button disabled={action.pending}
              onClick={() => update('ban.remove', { value: item.Value, tag: tagFrom(item.Target) })}>Unban</Button></td>}</tr>)}
        </Table> : <Empty>No targeted bans.</Empty>}
        {admin && <form className="tool-row" onSubmit={event => { event.preventDefault(); update('ban.save', fields(event)); }}>
          <Field label="IP or CIDR" name="value" required /><Field label="Reason" name="reason" required maxLength={256} />
          <Field label="Duration" name="duration" defaultValue="24h" required /><Target tags={data.tags} />
          <Button disabled={action.pending}>Add targeted ban</Button>
        </form>}
      </Section>
      <Section title="Feed subscriptions" hint="Adding a target scopes the feed to subscribers. Removing the last target leaves the feed private and unsubscribed.">
        {data.subscriptions.length ? <Table columns={['Feed', 'Target', ...(admin ? ['Actions'] : [])]}>
          {data.subscriptions.map(item => <tr key={item.Target + item.Value}><td>{item.Value}</td><td>{item.Target}</td>
            {admin && <td><Button disabled={action.pending} onClick={() => update('feed.remove', { value: item.Value, tag: tagFrom(item.Target) })}>Remove</Button></td>}</tr>)}
        </Table> : <Empty>No targeted subscriptions.</Empty>}
        {admin && <Data query={feeds.query} onRetry={feeds.refresh}>{catalogue => <form className="tool-row" onSubmit={event => { event.preventDefault(); update('feed.add', fields(event)); }}>
          <label className="field">Feed<select name="value" required><option value="">Choose a feed</option>
            {catalogue.feeds.filter(feed => feed.ID !== 'tor-exits').map(feed => <option key={feed.ID} value={feed.ID}>{feed.Name}</option>)}</select></label>
          <Target tags={data.tags} /><Button disabled={action.pending}>Subscribe target</Button>
        </form>}</Data>}
      </Section>
      {admin && <Section title="Engine lifecycle" hint="Revoking or archiving stops private CAPI access. Delete permanently removes engine history and requires archive first.">
        <div className="section-foot flex gap-2 flex-wrap">
          {data.state !== 'archived' && <Button disabled={action.pending} onClick={() => { if (window.confirm('Invalidate the existing credentials and issue new ones?')) update('rotate'); }}>Rotate credentials</Button>}
          {data.state === 'active' && <Button disabled={action.pending} onClick={() => { if (window.confirm('Revoke this engine’s access?')) update('revoke'); }}>Revoke access</Button>}
          {data.state !== 'archived' ? <Button disabled={action.pending} onClick={() => { if (window.confirm('Archive this engine and revoke its access?')) update('archive'); }}>Archive</Button> :
            <Button className="danger" disabled={action.pending} onClick={() => { if (window.confirm('Permanently delete the engine and its alerts?')) update('delete'); }}>Delete engine</Button>}
        </div>
      </Section>}
    </>}</Data>
  </>;
}

function tagFrom(target: string) {
  return target.startsWith('tag:') ? target.slice(4) : '';
}

function Target({ tags }: { tags: string[] }) {
  return <label className="field">Target<select name="tag"><option value="">This engine</option>
    {tags.map(tag => <option key={tag} value={tag}>Tag: {tag}</option>)}</select></label>;
}
