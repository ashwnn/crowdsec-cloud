import { useState } from 'react';
import { ArrowLeft, ArrowRight, Download, Plus, RefreshCw, Server, X } from 'lucide-react';
import { Link, useSearchParams } from 'react-router-dom';
import { z } from 'zod';
import { send, useQuery } from './api';
import type { Session } from './api';
import { emptySchema, feedSchema, fleetSchema, policySchema } from './schema';
import { Button, Data, Empty, ExternalLink, Feedback, Field, PageHeading, Section, Spark, Table, count, fields, useAction } from './ui';
import { preserveRange } from './time';

const agentResponse = z.object({ credentials: z.string() });

export function Fleet({ session }: { session: Session }) {
  const { query, refresh } = useQuery('fleet', fleetSchema);
  const [credentials, setCredentials] = useState('');
  const action = useAction();
  return <>
    <PageHeading title="Security Engines" hint="Provision and monitor the watchers reporting to your private CAPI." />
    <Data query={query} onRetry={refresh}>{data => <>
      <Section title="Engine Inventory" hint="Health reflects the freshness of reported telemetry.">
        {data.watchers.length ? <Table columns={['Engine', 'Reporting status', 'Last seen (UTC)', 'Alerts · 24h']}>{data.watchers.map(engine => <tr key={engine.Name}>
          <td className="strong"><Link className="text-link fleet-name" to={'/fleet/' + encodeURIComponent(engine.Name)}><Server size={14} aria-hidden="true" />{engine.DisplayName || engine.Name}</Link></td>
          <td><span className={'pill ' + (engine.State === 'active' ? engine.Age : 'stale')}><span className="status-dot" />{engine.State === 'active' ? engine.Status : engine.State}</span></td>
          <td className="muted">{engine.Reported || '—'}</td><td className="trend-cell tabular-nums"><Spark points={engine.Trend} />{count.format(engine.Alerts)}</td>
        </tr>)}</Table> : <Empty>No engines have been provisioned.</Empty>}
      </Section>
      {session.role === 'admin' && <Section title="Add an Engine" hint="Provision an existing CrowdSec install without hosted enrollment.">
        {data.agentConfigured ? <form className="tool-row" onSubmit={event => {
          event.preventDefault();
          const values = fields(event);
          setCredentials('');
          void action.run(async () => {
            const result = await send('fleet', session.csrf, values, agentResponse);
            setCredentials(result.credentials);
            refresh();
          }, 'Engine provisioned. Copy its credentials now.');
        }}>
          <Field label="Machine name" name="machine" placeholder="edge-london" required maxLength={128} spellCheck={false} />
          <Button className="primary" disabled={action.pending}><Plus size={15} aria-hidden="true" />Add engine</Button>
        </form> : <Empty>Set a public URL before provisioning engines.</Empty>}
        {action.feedback && <div className="section-foot"><Feedback {...action.feedback} /></div>}
        {credentials && <div className="secret-panel"><div className="flex items-center justify-between gap-3"><h3>Online API Credentials</h3>
          <Button className="icon-button" aria-label="Dismiss credentials" onClick={() => setCredentials('')}><X size={16} /></Button></div>
          <p>Save this once as <code>/etc/crowdsec/online_api_credentials.yaml</code> with mode <code>0600</code>, then restart CrowdSec.</p>
          {data.agentLoopback && <p>The advertised URL is loopback. A remote engine cannot reach it; set a reachable HTTPS URL first.</p>}
          <pre>{credentials}</pre>
          {data.agentCA && <a className="button" href="/api/console/fleet/ca.crt"><Download size={15} aria-hidden="true" />Download the private CA</a>}
        </div>}
      </Section>}
    </>}</Data>
  </>;
}

export function Policies({ page, session }: { page: 'decisions' | 'allowlists'; session: Session }) {
  const { query, refresh } = useQuery(page, policySchema);
  const action = useAction(), [params] = useSearchParams();
  const allow = page === 'allowlists', admin = session.role === 'admin';
  function change(values: Record<string, string>) {
    void action.run(async () => { await send(page, session.csrf, values, emptySchema); refresh(); },
      values.operation === 'remove' ? 'Entry removed.' : 'Policy saved.');
  }
  return <>
    <PageHeading title={allow ? 'Allowlists' : 'Decisions'} hint={allow ? 'Exempt trusted IP addresses and ranges from private policy.' : 'Review manual and correlated bans delivered through the private stream.'} />
    {action.feedback && <Feedback {...action.feedback} />}
    <Section title={allow ? 'Trusted Addresses' : 'Active Bans'}
      hint={allow ? 'Allowlist entries take precedence during private distribution.' : 'Feed entries are counted on Overview but are not listed here.'}
      action={!allow && <Link className="text-link" to={{ pathname: '/blocklists', search: preserveRange(params).toString() }}>View blocklists <ArrowRight size={14} aria-hidden="true" /></Link>}>
      <Data query={query} onRetry={refresh}>{data => data.policies.length ? <Table columns={['Address or range', 'Origin', 'Reason', 'Expires (UTC)', ...(admin ? ['Actions'] : [])]}>
        {data.policies.map(item => <tr key={item.Value}><td><code>{item.Value}</code></td>
          <td><span className="pill">{item.Manual ? 'Manual' : 'Correlated'}</span></td><td>{item.Reason}</td><td className="muted">{item.Expiry}</td>
          {admin && <td>{item.Manual && <Button className="compact" disabled={action.pending} onClick={() => change({ operation: 'remove', value: item.Value })}>{allow ? 'Remove' : 'Unban'}</Button>}</td>}
        </tr>)}</Table> : <Empty>{allow ? 'No active allowlist entries.' : 'No active private bans.'}</Empty>}</Data>
    </Section>
    {admin && <Section title={allow ? 'Add an Allowlist Entry' : 'Add a Manual Ban'} hint="Use an explicit expiration and a reason for the audit trail.">
      <form className="tool-row" onSubmit={event => { event.preventDefault(); change({ ...fields(event), operation: 'save' }); }}>
        <Field label="IP or CIDR" name="value" required spellCheck={false} placeholder="192.0.2.0/24" />
        <Field label="Duration" name="duration" defaultValue="24h" required spellCheck={false} />
        <Field label="Reason" name="reason" required />
        <Button className="primary" disabled={action.pending}><Plus size={15} aria-hidden="true" />{allow ? 'Add entry' : 'Create ban'}</Button>
      </form>
    </Section>}
  </>;
}

export function Feeds({ session }: { session: Session }) {
  const [params, setParams] = useSearchParams();
  const { query, refresh } = useQuery('feeds?' + params, feedSchema);
  const action = useAction(), admin = session.role === 'admin';
  function change(values: Record<string, string>) {
    void action.run(async () => { await send('feeds', session.csrf, values, emptySchema); refresh(); }, 'Blocklist updated.');
  }
  function select(next: Record<string, string>) {
    const updated = new URLSearchParams(params);
    for (const [key, value] of Object.entries(next)) {
      if (value) updated.set(key, value);
      else updated.delete(key);
    }
    setParams(updated);
  }
  return <>
    <PageHeading title="Blocklists" hint="Manage independent threat feeds and inspect the entries currently available." />
    {admin && <Link className="button" to="/blocklists/destinations">Delivery Destinations</Link>}
    {action.feedback && <Feedback {...action.feedback} />}
    <Data query={query} onRetry={refresh}>{data => <>
      <Section title="Feed Catalogue" hint="Sources are independently maintained and opt-in.">
        <div className="feed-list">{data.feeds.map(feed => <article key={feed.ID} className="feed-item">
          <div><span className="pill">{feed.Category}</span><h3>{feed.Name}</h3><p>{feed.Description}</p>
            {feed.Terms ? <ExternalLink href={feed.Terms}>{feed.Provenance}</ExternalLink> : <span className="muted">{feed.Provenance}</span>}
            {feed.SourceURL && feed.SourceURL !== feed.Terms && <p><ExternalLink href={feed.SourceURL}>Download source</ExternalLink></p>}
            {feed.RefreshInterval && <p className="muted">{feed.RefreshInterval}</p>}
            {feed.Mode && <p className="muted">Mode: {feed.Mode === 'ban' ? 'Ban' : 'Label only'}</p>}</div>
          <div className="feed-stat"><strong>{count.format(feed.Count)}</strong><span>entries</span></div>
          <div><Spark points={feed.Trend} width={120} height={30} /><small className="muted block">{feed.Refreshed}</small></div>
          <div className="feed-actions">
            <Button className="compact" onClick={() => select({ feed: feed.ID, q: '', page: '' })}>Inspect</Button>
            {admin && <><Button className="compact" disabled={action.pending} onClick={() => change({ operation: feed.Enabled ? 'disable' : 'enable', source: feed.ID })}>{feed.Enabled ? 'Disable' : 'Enable'}</Button>
              {feed.Mode && <Button className="compact" disabled={action.pending} onClick={() => change({ operation: 'mode', source: feed.ID, mode: feed.Mode === 'ban' ? 'label' : 'ban' })}>{feed.Mode === 'ban' ? 'Label only' : 'Ban Tor exits'}</Button>}
              {feed.Builtin && <Button className="compact icon-button" aria-label={`Refresh ${feed.Name}`} disabled={action.pending} onClick={() => change({ operation: 'refresh', source: feed.ID })}><RefreshCw size={15} /></Button>}</>}
          </div>
        </article>)}</div>
      </Section>
      {data.entries.Feed && <Section title={'Entries · ' + data.entries.Feed} hint="Unexpired entries in the selected snapshot.">
        <form className="tool-row" key={data.entries.Feed + data.entries.Search} onSubmit={event => {
          event.preventDefault(); select({ q: fields(event).q ?? '', page: '' });
        }}><Field label="Search entries" name="q" defaultValue={data.entries.Search} maxLength={64} spellCheck={false} /><Button>Search</Button></form>
        {data.entries.Entries.length ? <Table columns={['Value', 'Expires (UTC)']}>{data.entries.Entries.map(item => <tr key={item.Name}><td><code>{item.Name}</code></td><td className="muted">{item.Date}</td></tr>)}</Table> : <Empty>No matching entries.</Empty>}
        <div className="section-foot pagination">
          <Button className="compact" disabled={!data.entries.Previous} onClick={() => select({ page: String(data.entries.Previous) })}><ArrowLeft size={14} aria-hidden="true" />Previous</Button>
          <span>Page {data.entries.Number}</span>
          <Button className="compact" disabled={!data.entries.Next} onClick={() => select({ page: String(data.entries.Next) })}>Next<ArrowRight size={14} aria-hidden="true" /></Button>
        </div>
      </Section>}
      {admin && <Section title="Import a Custom Snapshot" hint="Paste up to 250 IP addresses or CIDRs. Custom snapshots expire after seven days.">
        <form className="form-stack section-foot" onSubmit={event => { event.preventDefault(); change({ ...fields(event), operation: 'custom' }); }}>
          <Field label="List name" name="source" required maxLength={32} spellCheck={false} />
          <label className="field">Addresses<textarea name="entries" required rows={4} spellCheck={false} /></label>
          <Button className="primary" disabled={action.pending}><Plus size={15} aria-hidden="true" />Import snapshot</Button>
        </form>
      </Section>}
    </>}</Data>
  </>;
}
