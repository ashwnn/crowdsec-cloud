import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { rangedPath } from './time';
import { Confirm, Editor } from './forms';
import { z } from 'zod';
import { send, useQuery } from './api';
import type { Session } from './api';
import { feedSchema } from './schema';
import { Button, Data, Empty, Field, PageHeading, Section, fields, useAction } from './ui';

const formats = { plain: 'Plain text', pfsense: 'pfSense', opnsense: 'OPNsense', mikrotik: 'MikroTik', nginx: 'nginx', cloudflare: 'Cloudflare IP list JSON' };
const formatSchema = z.enum(['plain', 'pfsense', 'opnsense', 'mikrotik', 'nginx', 'cloudflare']);
const item = z.object({ ID: z.string(), Name: z.string(), Format: formatSchema, Expiry: z.number(), Feeds: z.array(z.string()) });
const schema = z.object({ destinations: z.array(item).nullable() });
const resultSchema = z.object({ url: z.string().optional() });
const endpoint = 'blocklist-destinations';

export function Destinations({ session }: { session: Session }) {
  const [params] = useSearchParams();
  const { query, refresh } = useQuery(endpoint, schema);
  const feeds = useQuery('feeds', feedSchema);
  const action = useAction();
  const [secret, setSecret] = useState('');
  async function save(values: Record<string, string>) {
    const result = await send(endpoint, session.csrf, values, resultSchema);
    if (result.url) setSecret(result.url);
    if (values.operation === 'delete') setSecret('');
    refresh();
  }
  function update(values: Record<string, string>) {
    void action.run(() => save(values), 'Destination updated.');
  }
  return <>
    <PageHeading title="Delivery Destinations" hint="Give each firewall or integration its own feed subscriptions and download credential."
      action={<div className="heading-actions"><Link className="button" to={rangedPath('/blocklists', params)}>Back to blocklists</Link>
        <Editor trigger="New destination" title="New Destination" hint="Credentials expire after 90 days. Rotate the URL to renew access."
          submit="Create destination" success="Destination created. Copy its URL now." disabled={action.pending}
          onSave={values => save({ ...values, operation: 'create' })}>
          <Field label="Destination name" name="name" maxLength={100} required placeholder="Home firewall" />
          <label className="field">Format<select name="format">
            {formatSchema.options.map(format => <option key={format} value={format}>{formats[format]}</option>)}
          </select></label>
        </Editor>
      </div>} />
    {secret && <div className="secret-panel"><h3>Private Download URL</h3>
      <p>Save this URL now. It is not shown again after you leave this page.</p>
      <pre>{secret}</pre><Button onClick={() => setSecret('')}>Dismiss</Button></div>}
    <Data query={query} onRetry={refresh}>{data => data.destinations?.length ? data.destinations.map(destination =>
      <Section key={destination.ID} title={destination.Name}
        hint={formats[destination.Format] + ' · Credential expires ' + new Date(destination.Expiry * 1000).toISOString().slice(0, 10) + ' UTC'}>
        <div className="section-foot flex gap-2 flex-wrap">
          {destination.Feeds.length ? destination.Feeds.map(feed => <Button key={feed} className="compact" disabled={action.pending}
            onClick={() => update({ operation: 'unsubscribe', id: destination.ID, feed })}>Remove {feed}</Button>) : <span className="muted">No feed subscriptions.</span>}
        </div>
        <Data query={feeds.query} onRetry={feeds.refresh}>{data => {
          const available = data.feeds.filter(feed => feed.ID !== 'tor-exits' && !destination.Feeds.includes(feed.ID));
          return available.length ? <form className="tool-row" onSubmit={event => {
            event.preventDefault(); update({ ...fields(event), operation: 'subscribe', id: destination.ID });
          }}>
            <label className="field">Feed<select name="feed">{available.map(feed => <option key={feed.ID} value={feed.ID}>{feed.Name}</option>)}</select></label>
            <Button disabled={action.pending}>Subscribe</Button>
          </form> : null;
        }}</Data>
        <div className="section-foot flex gap-2 flex-wrap">
          <Confirm label="Rotate URL" subject={destination.Name} hint="The old download URL will stop working." disabled={action.pending}
            onConfirm={() => update({ operation: 'rotate', id: destination.ID })} />
          <Confirm danger label="Delete destination" subject={destination.Name} hint="This removes the destination and revokes its URL." disabled={action.pending}
            onConfirm={() => update({ operation: 'delete', id: destination.ID })} />
        </div>
      </Section>) : <Empty>No delivery destinations configured.</Empty>}</Data>
  </>;
}
