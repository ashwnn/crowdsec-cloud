import { useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import { KeyRound, MoreHorizontal, Plus, X } from 'lucide-react';
import * as Dropdown from '@radix-ui/react-dropdown-menu';
import { z } from 'zod';
import { send, useQuery } from './api';
import type { Session } from './api';
import { PasskeyManagement } from './passkeys';
import { settingsSchema, totpSchema } from './schema';
import { Button, Data, Empty, Field, PageHeading, Section, Table, fields, useAction } from './ui';

const settingsResult = z.object({ token: z.string().optional(), signInRequired: z.boolean().optional() });
const securityResult = z.object({ seed: z.string().optional(), signInRequired: z.boolean().optional() });
type AccessProps = { session: Session; onSignedOut: () => void };
type SettingsDialog = { kind: 'create' | 'token' } | { kind: 'password' | 'delete'; username: string };

export function Settings({ session, onSignedOut }: AccessProps) {
  const { query, refresh } = useQuery('settings', settingsSchema);
  const action = useAction();
  const [dialog, setDialog] = useState<SettingsDialog | null>(null);
  const [dialogError, setDialogError] = useState('');
  const [token, setToken] = useState('');
  function change(values: Record<string, string>, close = false) {
    setDialogError('');
    void action.run(async () => {
      const response = await send('settings', session.csrf, values, settingsResult);
      if (close) setDialog(null);
      if (response.signInRequired) onSignedOut();
      if (response.token) setToken(response.token);
      refresh();
    }, 'Workspace settings updated.', close ? setDialogError : undefined);
  }
  return <>
    <PageHeading title="Workspace Settings" hint="Manage local accounts, automation access, and the administrative audit trail." />
    <Data query={query} onRetry={refresh}>{data => <>
      <Section title="Users" hint="Admins manage the workspace. Viewers can inspect operational data."
        action={<Button className="primary" onClick={() => setDialog({ kind: 'create' })}><Plus size={15} aria-hidden="true" />Add user</Button>}>
        <Table columns={['Username', 'Role', 'Status', 'Actions']}>{data.Users.map(user => <tr key={user.Name}>
          <td className="strong">{user.Name}</td><td className="capitalize">{user.Role}</td>
          <td><span className={'pill ' + (user.Disabled ? 'stale' : 'fresh')}><span className="status-dot" />{user.Disabled ? 'Disabled' : 'Active'}</span></td>
          <td><Dropdown.Root modal={false}>
            <Dropdown.Trigger asChild><Button className="compact icon-button" aria-label={'Manage ' + user.Name}><MoreHorizontal size={17} /></Button></Dropdown.Trigger>
            <Dropdown.Portal><Dropdown.Content className="menu" align="end" sideOffset={6}>
              <Dropdown.Item disabled={user.LastAdmin || action.pending} onSelect={() => change({ operation: 'user.role', username: user.Name, role: user.Role === 'admin' ? 'viewer' : 'admin' })}>Make {user.Role === 'admin' ? 'viewer' : 'admin'}</Dropdown.Item>
              <Dropdown.Item disabled={user.LastAdmin || action.pending} onSelect={() => change({ operation: user.Disabled ? 'user.enable' : 'user.disable', username: user.Name })}>{user.Disabled ? 'Enable account' : 'Disable account'}</Dropdown.Item>
              <Dropdown.Item onSelect={() => setDialog({ kind: 'password', username: user.Name })}>Reset password</Dropdown.Item>
              <Dropdown.Item disabled={user.LastAdmin || action.pending} onSelect={() => setDialog({ kind: 'delete', username: user.Name })}>Delete user</Dropdown.Item>
            </Dropdown.Content></Dropdown.Portal>
          </Dropdown.Root></td>
        </tr>)}</Table>
      </Section>
      <Section title="Automation Tokens" hint="Tokens grant read-only status access and expire after 30 days."
        action={<Button onClick={() => setDialog({ kind: 'token' })}><KeyRound size={15} aria-hidden="true" />New token</Button>}>
        {token && <div className="secret-panel">
          <div className="flex items-center justify-between"><h3>Copy This Token Now</h3><Button className="icon-button" aria-label="Dismiss token" onClick={() => setToken('')}><X size={16} /></Button></div>
          <pre>{token}</pre><p>Send it as a Bearer token to <code>/api/v1/automation/status</code>. It is shown only once.</p>
        </div>}
        {data.Tokens.length ? <Table columns={['Token', 'Label', 'Expires (UTC)', 'Actions']}>{data.Tokens.map(item => <tr key={item.Name}>
          <td><code>{item.Name}</code></td><td>{item.Detail}</td><td className="muted">{item.Date}</td>
          <td><Button className="compact" disabled={action.pending} onClick={() => change({ operation: 'token.revoke', id: item.Name })}>Revoke</Button></td>
        </tr>)}</Table> : <Empty>No active tokens.</Empty>}
      </Section>
      <Section title="Audit History" hint="Recent administrative actions, newest first.">
        {data.Audit.length ? <Table columns={['Actor', 'Action', 'Time (UTC)']}>{data.Audit.map((item, index) => <tr key={index}>
          <td>{item.Name}</td><td>{item.Detail}</td><td className="muted">{item.Date}</td>
        </tr>)}</Table> : <Empty>No audit entries.</Empty>}
      </Section>
    </>}</Data>
    <Dialog.Root open={dialog !== null} onOpenChange={open => {
      if (!open && !action.pending) { setDialog(null); setDialogError(''); }
    }}>
      <Dialog.Portal><Dialog.Overlay className="overlay" /><Dialog.Content className="modal">
        {dialog && <><Dialog.Title>{({ create: 'Add user', token: 'Create token', password: 'Reset password', delete: 'Delete user' })[dialog.kind]}</Dialog.Title>
          <Dialog.Description>{'username' in dialog ? `Account: ${dialog.username}` : 'This action is recorded in the audit log.'}</Dialog.Description>
          <form className="form-stack" onSubmit={event => {
            event.preventDefault();
            const values = fields(event);
            change({ ...values, ...('username' in dialog ? { username: dialog.username } : {}),
              operation: ({ create: 'user.create', token: 'token.create', password: 'user.password', delete: 'user.delete' })[dialog.kind] }, true);
          }}>
            {dialog.kind === 'create' && <><Field label="Username" name="username" maxLength={32} required />
              <label className="field">Role<select name="role"><option value="viewer">Viewer</option><option value="admin">Admin</option></select></label></>}
            {(dialog.kind === 'create' || dialog.kind === 'password') && <Field label="New password" name="password" type="password" autoComplete="new-password"
              hint="Use 16–72 bytes. Some characters take more than one byte." required onInput={({ currentTarget }) => {
                const size = new TextEncoder().encode(currentTarget.value).length;
                currentTarget.setCustomValidity(size && (size < 16 || size > 72) ? 'Use a password of 16–72 bytes.' : '');
              }} />}
            {dialog.kind === 'token' && <Field label="Label" name="label" required maxLength={64} />}
            {dialog.kind === 'delete' && <p>This permanently removes this user and revokes their sessions and tokens.</p>}
            {dialogError && <div className="notice error" role="alert">{dialogError}</div>}
            <div className="flex gap-2"><Dialog.Close className="button" type="button" disabled={action.pending}>Cancel</Dialog.Close>
              <Button className={dialog.kind === 'delete' ? 'danger' : 'primary'} disabled={action.pending}>{dialog.kind === 'delete' ? 'Delete user' : 'Save'}</Button></div>
          </form></>}
      </Dialog.Content></Dialog.Portal>
    </Dialog.Root>
  </>;
}

export function Security({ session, onSignedOut }: AccessProps) {
  const { query, refresh } = useQuery('totp', totpSchema);
  const [seed, setSeed] = useState('');
  const action = useAction();
  function change(values: Record<string, string>) {
    void action.run(async () => {
      const data = await send('totp', session.csrf, values, securityResult);
      if (data.seed) setSeed(data.seed);
      if (data.signInRequired) onSignedOut();
    }, 'Account security updated.');
  }
  return <>
    <PageHeading title="Account Security" hint="Manage passkeys and authenticator-based two-step sign-in for your account." />
    <Data query={query} onRetry={refresh}>{data => <Section title="Two-Step Sign-In" hint={data.enabled ? 'An authenticator code is required at sign-in.' : 'Protect your account with a time-based authenticator code.'}>
      {!data.enabled && !seed ? <div className="section-foot"><Button className="primary" disabled={action.pending} onClick={() => change({ operation: 'start' })}>Set up authenticator</Button></div> :
        <form className="form-stack section-foot" onSubmit={event => {
          event.preventDefault();
          change({ ...fields(event), seed, operation: data.enabled ? 'disable' : 'enable' });
        }}>
          {seed && <div className="secret-panel"><h3>Authenticator Setup Key</h3><p>Add this key to your authenticator, then enter the current code.</p><pre>{seed}</pre></div>}
          <Field label="Current password" name="password" type="password" autoComplete="current-password" required />
          <Field label="Authenticator code" name="code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} pattern="[0-9]{6}" required />
          <Button className={data.enabled ? 'danger' : 'primary'} disabled={action.pending}>{data.enabled ? 'Disable two-step sign-in' : 'Verify and enable'}</Button>
        </form>}
    </Section>}</Data>
    <PasskeyManagement session={session} />
  </>;
}
