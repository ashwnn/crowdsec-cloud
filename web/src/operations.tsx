import { useLayoutEffect, useRef, useState } from 'react';
import { ArrowLeft, ArrowRight, Download, RefreshCw, Server, X } from 'lucide-react';
import { Editor, PolicyFields } from './forms';
import { Link, useSearchParams } from 'react-router-dom';
import { z } from 'zod';
import { send, useQuery } from './api';
import type { Session } from './api';
import { emptySchema, feedSchema, fleetSchema, policySchema } from './schema';
import { Button, Data, Empty, ExternalLink, Field, PageHeading, Section, Spark, Table, count, fields, useAction } from './ui';
import { preserveRange, rangedPath } from './time';

const agentResponse = z.object({ credentials: z.string() });

export function Fleet({ session }: { session: Session }) {
  const [params] = useSearchParams();
  const { query, refresh } = useQuery('fleet', fleetSchema);
  const [credentials, setCredentials] = useState('');
  return <>
    <PageHeading title="Security Engines" hint="Provision and monitor the watchers reporting to your private CAPI."
      action={session.role === 'admin' && query.state === 'ready' && query.data.agentConfigured &&
        <Editor trigger="Add engine" title="Add an Engine" hint="Use a unique name for the machine running CrowdSec."
          submit="Add engine" success="Engine provisioned. Copy its credentials now." onSave={async values => {
            const result = await send('fleet', session.csrf, values, agentResponse);
            setCredentials(result.credentials);
            refresh();
          }}><Field label="Machine name" name="machine" placeholder="edge-london" required maxLength={128} spellCheck={false} /></Editor>} />
    {credentials && <div className="secret-panel"><div className="flex items-center justify-between gap-3"><h3>Online API Credentials</h3>
      <Button className="icon-button" aria-label="Dismiss credentials" onClick={() => setCredentials('')}><X size={16} /></Button></div>
      <p>Save this once as <code>/etc/crowdsec/online_api_credentials.yaml</code> with mode <code>0600</code>, then restart CrowdSec.</p>
      <pre>{credentials}</pre>
      {query.state === 'ready' && query.data.agentLoopback && <p>The advertised URL is loopback. A remote engine cannot reach it; set a reachable HTTPS URL first.</p>}
      {query.state === 'ready' && query.data.agentCA && <a className="button" href="/api/console/fleet/ca.crt"><Download size={15} aria-hidden="true" />Download the private CA</a>}
    </div>}
    <Data query={query} onRetry={refresh}>{data => <>
      <Section title="Engine Inventory" hint="Health reflects the freshness of reported telemetry.">
        {data.watchers.length ? <Table columns={['Engine', 'Reporting status', 'Last seen (UTC)', 'Alerts · 24h']}>{data.watchers.map(engine => <tr key={engine.Name}>
          <td className="strong"><Link className="text-link fleet-name" to={rangedPath('/fleet/' + encodeURIComponent(engine.Name), params)}><Server size={14} aria-hidden="true" />{engine.DisplayName || engine.Name}</Link></td>
          <td><span className={'pill ' + (engine.State === 'active' ? engine.Age : 'stale')}><span className="status-dot" />{engine.State === 'active' ? engine.Status : engine.State}</span></td>
          <td className="muted">{engine.Reported || '—'}</td><td className="trend-cell tabular-nums"><Spark points={engine.Trend} />{count.format(engine.Alerts)}</td>
        </tr>)}</Table> : <Empty>No engines have been provisioned.</Empty>}
      </Section>
      {session.role === 'admin' && !data.agentConfigured && <Empty>Set a public URL before provisioning engines.</Empty>}
    </>}</Data>
  </>;
}

export function Policies({ page, session }: { page: 'decisions' | 'allowlists'; session: Session }) {
  const { query, refresh } = useQuery(page, policySchema);
  const action = useAction(), [params] = useSearchParams();
  const allow = page === 'allowlists', admin = session.role === 'admin';
  async function change(values: Record<string, string>) {
    await send(page, session.csrf, values, emptySchema);
    refresh();
  }
  const create = allow ? 'Add entry' : 'Create ban';
  return <>
    <PageHeading title={allow ? 'Allowlists' : 'Decisions'} hint={allow ? 'Exempt trusted IP addresses and ranges from private policy.' : 'Review manual and correlated bans delivered through the private stream.'}
      action={admin && <Editor key={page} trigger={create} title={allow ? 'Add an Allowlist Entry' : 'Add a Manual Ban'}
        hint={allow ? 'This address will be exempt from private bans across your fleet.' : 'This ban applies to all engines. For a targeted ban, open an engine in Fleet.'}
        submit={create} success={allow ? 'Allowlist entry added.' : 'Manual ban created.'} disabled={action.pending}
        onSave={values => change({ ...values, operation: 'save' })}><PolicyFields /></Editor>} />
    <Section title={allow ? 'Trusted Addresses' : 'Active Bans'}
      hint={allow ? 'Allowlist entries take precedence during private distribution.' : 'Feed entries are counted on Overview but are not listed here.'}
      action={!allow && <Link className="text-link" to={{ pathname: '/blocklists', search: preserveRange(params).toString() }}>View blocklists <ArrowRight size={14} aria-hidden="true" /></Link>}>
      <Data query={query} onRetry={refresh}>{data => data.policies.length ? <Table columns={['Address or range', 'Origin', 'Reason', 'Expires (UTC)', ...(admin ? ['Actions'] : [])]}>
        {data.policies.map(item => <tr key={item.Value}><td><code>{item.Value}</code></td>
          <td><span className="pill">{item.Manual ? 'Manual' : 'Correlated'}</span></td><td>{item.Reason}</td><td className="muted">{item.Expiry}</td>
          {admin && <td>{item.Manual && <Button className="compact" disabled={action.pending} onClick={() =>
            void action.run(() => change({ operation: 'remove', value: item.Value }), 'Entry removed.')}>{allow ? 'Remove' : 'Unban'}</Button>}</td>}
        </tr>)}</Table> : <Empty>{allow ? 'No active allowlist entries.' : 'No active private bans.'}</Empty>}</Data>
    </Section>
  </>;
}

export function Feeds({ session }: { session: Session }) {
  const [params, setParams] = useSearchParams();
  const { query, refresh } = useQuery('feeds?' + params, feedSchema);
  const action = useAction(), admin = session.role === 'admin';
  const feedID = params.get('feed');
  const previous = useRef<string | null>(null);
  const inspect = useRef<HTMLButtonElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => {
    if (query.state !== 'ready' || query.data.entries.Feed !== (feedID ?? '')) return;
    if (feedID) {
      previous.current = feedID;
      heading.current?.focus({ preventScroll: true });
      window.scrollTo(0, 0);
    } else if (previous.current) {
      inspect.current?.focus({ preventScroll: true });
      inspect.current?.scrollIntoView({ block: 'center' });
      previous.current = null;
    }
  }, [query, feedID]);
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
    <PageHeading title="Blocklists" hint={feedID ? 'Inspect unexpired entries in the selected snapshot.' : 'Review source terms before enabling a feed.'}
      action={feedID ? <Button onClick={() => select({ feed: '', q: '', page: '' })}><ArrowLeft size={15} />Back to catalogue</Button>
        : admin && <div className="heading-actions">
          <Link className="button" to={rangedPath('/blocklists/destinations', params)}>Delivery Destinations</Link>
          <Editor trigger="Import snapshot" title="Import a Custom Snapshot" hint="Paste up to 250 IP addresses or CIDRs, one per line. Snapshots expire after seven days."
            submit="Import snapshot" success="Snapshot imported." disabled={action.pending} onSave={async values => {
              await send('feeds', session.csrf, { ...values, operation: 'custom' }, emptySchema);
              refresh();
            }}>
            <Field label="List name" name="source" required maxLength={32} spellCheck={false} placeholder="home-network" />
            <label className="field">Addresses<textarea name="entries" required rows={6} spellCheck={false} placeholder="192.0.2.0/24" /></label>
          </Editor>
        </div>} />
    <Data query={query} onRetry={refresh}>{data => <>
      {!feedID && <Section title="Feed Catalogue" hint={`${data.feeds.filter(feed => feed.Enabled).length} of ${data.feeds.length} enabled · enabled feeds first`}>
        <div className="feed-list">{[...data.feeds].sort((a, b) => Number(b.Enabled) - Number(a.Enabled)).map(feed => <article key={feed.ID} className="feed-item">
          <div><span className="pill">{feed.Category}</span> {feed.Enabled && <span className="pill fresh">Enabled</span>}<h3>{feed.Name}</h3><p>{feed.Description}</p>
            {feed.Terms ? <ExternalLink href={feed.Terms}>{feed.Provenance}</ExternalLink> : <span className="muted">{feed.Provenance}</span>}
            {feed.SourceURL && feed.SourceURL !== feed.Terms && <p><ExternalLink href={feed.SourceURL}>Download source</ExternalLink></p>}
            {feed.RefreshInterval && <p className="muted">{feed.RefreshInterval}</p>}
            {feed.Mode && <p className="muted">Mode: {feed.Mode === 'ban' ? 'Ban' : 'Label only'}</p>}</div>
          <div className="feed-stat"><strong>{count.format(feed.Count)}</strong><span>entries</span></div>
          <div><Spark points={feed.Trend} width={120} height={30} /><small className="muted block">{feed.Refreshed}</small></div>
          <div className="feed-actions">
            <Button className="compact" ref={node => { if (feed.ID === previous.current) inspect.current = node; }}
              aria-label={'Inspect ' + feed.Name} onClick={() => select({ feed: feed.ID, q: '', page: '' })}>Inspect</Button>
            {admin && <><Button className="compact" disabled={action.pending} onClick={() => change({ operation: feed.Enabled ? 'disable' : 'enable', source: feed.ID })}>{feed.Enabled ? 'Disable' : 'Enable'}</Button>
              {feed.Mode && <Button className="compact" disabled={action.pending} onClick={() => change({ operation: 'mode', source: feed.ID, mode: feed.Mode === 'ban' ? 'label' : 'ban' })}>{feed.Mode === 'ban' ? 'Label only' : 'Ban Tor exits'}</Button>}
              {feed.Builtin && <Button className="compact icon-button" aria-label={`Refresh ${feed.Name}`} disabled={action.pending} onClick={() => change({ operation: 'refresh', source: feed.ID })}><RefreshCw size={15} /></Button>}</>}
          </div>
        </article>)}</div>
      </Section>}
      {feedID && !data.entries.Feed && <Empty>Unable to open this snapshot.</Empty>}
      {data.entries.Feed && <section className="section">
        <div className="section-head"><h2 tabIndex={-1} ref={heading}>Entries · {data.feeds.find(feed => feed.ID === data.entries.Feed)?.Name ?? data.entries.Feed}</h2></div>
        <form className="tool-row" key={data.entries.Feed + data.entries.Search} onSubmit={event => {
          event.preventDefault(); select({ q: fields(event).q ?? '', page: '' });
        }}><Field label="Search entries" name="q" defaultValue={data.entries.Search} maxLength={64} spellCheck={false} /><Button>Search</Button>
          {data.entries.Search && <Button type="button" onClick={() => select({ q: '', page: '' })}>Clear</Button>}</form>
        {data.entries.Entries.length ? <Table columns={['Value', 'Expires (UTC)']}>{data.entries.Entries.map(item => <tr key={item.Name}><td><code>{item.Name}</code></td><td className="muted">{item.Date}</td></tr>)}</Table>
          : <Empty>{data.entries.Search || data.entries.Previous ? 'No matching entries.' : 'No active entries. Check the feed status in the catalogue.'}</Empty>}
        <div className="section-foot pagination">
          <Button className="compact" disabled={!data.entries.Previous} onClick={() => select({ page: String(data.entries.Previous) })}><ArrowLeft size={14} aria-hidden="true" />Previous</Button>
          <span>Page {data.entries.Number}</span>
          <Button className="compact" disabled={!data.entries.Next} onClick={() => select({ page: String(data.entries.Next) })}>Next<ArrowRight size={14} aria-hidden="true" /></Button>
        </div>
      </section>}
    </>}</Data>
  </>;
}
