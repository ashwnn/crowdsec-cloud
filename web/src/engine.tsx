import { useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { rangedPath } from './time';
import { Confirm, Editor, PolicyFields } from './forms';
import { z } from 'zod';
import { send, useQuery } from './api';
import type { Session } from './api';
import { engineSchema, feedSchema } from './schema';
import { Button, Data, Empty, Field, PageHeading, Section, Table, fields, useAction } from './ui';

const changeSchema = z.object({ credentials: z.string().optional() });

export function EngineDetail({ session }: { session: Session }) {
  const { id } = useParams();
  const [params] = useSearchParams();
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
        await navigate(rangedPath('/fleet', params));
      } else {
        setCredentials(result.credentials ?? '');
        refresh();
      }
    }, operation === 'rotate' ? 'Credentials rotated. Copy them now.' : 'Engine updated.');
  }
  return <>
    <PageHeading title={query.state === 'ready' ? query.data.name || query.data.id : id ?? 'Engine Details'}
      hint="Engine health, identity, and targeted private policy." action={<Link className="button" to={rangedPath('/fleet', params)}>Back to fleet</Link>} />
    {credentials && <div className="secret-panel"><h3>New Online API Credentials</h3>
      <p>Replace the credentials on this engine and restart CrowdSec. This value is not shown again after you leave this page.</p>
      <pre>{credentials}</pre><Button onClick={() => setCredentials('')}>Dismiss</Button></div>}
    <Data query={query} onRetry={refresh}>{data => <>
      <Section title="Engine Status"><Table columns={['Machine ID', 'State', 'Telemetry', 'Version', 'Last seen (UTC)', 'Tags']}>
        <tr><td><code>{data.id}</code></td><td>{data.state}</td><td>{data.health}</td><td>{data.version || 'Not reported'}</td>
          <td>{data.lastSeen || 'Never'}</td><td>{data.tags.join(', ') || 'None'}</td></tr>
      </Table></Section>
      {admin && <Section title="Engine Identity">
        <form className="tool-row" onSubmit={event => { event.preventDefault(); update('edit', fields(event)); }}>
          <Field label="Display name" name="name" defaultValue={data.name} maxLength={100} />
          <Field label="Tags (comma separated)" name="tags" defaultValue={data.tags.join(', ')} />
          <Button disabled={action.pending}>Save identity</Button>
        </form>
      </Section>}
      <Section title="Targeted Bans" hint="Apply a decision to this engine only, or to all engines carrying a selected tag."
        action={admin && <Editor trigger="Add targeted ban" title="Add a Targeted Ban" hint={`Applies to ${data.name || data.id} unless you select a tag.`}
          submit="Add targeted ban" success="Targeted ban added." disabled={action.pending} onSave={async values => {
            await send(endpoint, session.csrf, { ...values, operation: 'ban.save' }, changeSchema);
            refresh();
          }}><PolicyFields targeted /><Target tags={data.tags} /></Editor>}>
        {data.bans.length ? <Table columns={['Address', 'Target', 'Reason', 'Expires (UTC)', ...(admin ? ['Actions'] : [])]}>
          {data.bans.map(item => <tr key={item.Target + item.Value}><td><code>{item.Value}</code></td><td>{item.Target}</td>
            <td>{item.Reason}</td><td>{item.Expiry}</td>{admin && <td><Button disabled={action.pending}
              onClick={() => update('ban.remove', { value: item.Value, tag: tagFrom(item.Target) })}>Unban</Button></td>}</tr>)}
        </Table> : <Empty>No targeted bans.</Empty>}
      </Section>
      <Section title="Feed Subscriptions" hint="Adding a target scopes the feed to subscribers. Removing the last target leaves the feed private and unsubscribed.">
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
      {admin && <Section title="Engine Lifecycle" hint="Revoking or archiving stops private CAPI access. Delete permanently removes engine history and requires archive first.">
        <div className="section-foot flex gap-2 flex-wrap">
          {data.state !== 'archived' && <Confirm label="Rotate credentials" subject={data.id} hint="Existing credentials will stop working. Install the new credentials on the engine."
            disabled={action.pending} onConfirm={() => update('rotate')} />}
          {data.state === 'active' && <Confirm label="Revoke access" subject={data.id} hint="The engine will lose access to the private API."
            disabled={action.pending} onConfirm={() => update('revoke')} />}
          {data.state !== 'archived' ? <Confirm label="Archive" subject={data.id} hint="This also revokes access to the private API."
            disabled={action.pending} onConfirm={() => update('archive')} /> :
            <Confirm danger label="Delete engine" subject={data.id} hint="This permanently deletes the engine and its alerts."
              disabled={action.pending} onConfirm={() => update('delete')} />}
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
