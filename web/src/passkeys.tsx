import { z } from 'zod';
import { send, useQuery } from './api';
import type { Session } from './api';
import { emptySchema, rows } from './schema';
import { Confirm } from './forms';
import { Button, Data, Empty, Field, Section, Table, fields, useAction } from './ui';

const optionsSchema = z.object({ publicKey: z.custom<PublicKeyCredentialCreationOptionsJSON & PublicKeyCredentialRequestOptionsJSON>(
  value => typeof value === 'object' && value !== null && 'challenge' in value,
) });
const keysSchema = z.object({ enabled: z.boolean(), keys: rows(z.object({ ID: z.string(), Name: z.string() })) });

export function canUsePasskeys() {
  return window.isSecureContext && typeof PublicKeyCredential !== 'undefined' &&
    typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function' &&
    typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function';
}

function credentialResponse(credential: Credential | null) {
  if (!(credential instanceof PublicKeyCredential)) throw new Error('No passkey was returned.');
  return credential.toJSON();
}

export async function signInWithPasskey(csrf: string, mode: 'passwordless' | 'second-factor', values: Record<string, string>) {
  const path = 'passkeys/login';
  const { publicKey } = await send(path, csrf, { mode, ...(mode === 'second-factor' ? values : {}) }, optionsSchema);
  const credential = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(publicKey) });
  await send(path, csrf, { mode, code: values.code, response: credentialResponse(credential) }, emptySchema);
}

export function PasskeyManagement({ session }: { session: Session }) {
  const { query, refresh } = useQuery('passkeys', keysSchema);
  const action = useAction();
  return <Section title="Passkeys" hint="Sign in with your passkey, or use it with your password instead of an authenticator code. Passwordless sign-in still requires an authenticator code if enabled.">
    <Data query={query} onRetry={refresh}>{data => <>
      {data.keys.length ? <Table columns={['Name', 'Actions']}>{data.keys.map(key => <tr key={key.ID}><td>{key.Name}</td><td>
        <Confirm danger label="Delete" subject={key.Name} hint="You will no longer be able to sign in with this passkey." disabled={action.pending} onConfirm={() => void action.run(async () => {
          await send('passkeys/delete', session.csrf, { id: key.ID }, emptySchema);
          refresh();
        }, 'Passkey deleted.')} />
      </td></tr>)}</Table> : <Empty>No passkeys registered.</Empty>}
      {data.enabled && canUsePasskeys() ? <form className="form-stack section-foot" onSubmit={event => {
        event.preventDefault();
        const values = fields(event);
        void action.run(async () => {
          const path = 'passkeys/register';
          const { publicKey } = await send(path, session.csrf, values, optionsSchema);
          const credential = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(publicKey) });
          await send(path, session.csrf, { response: credentialResponse(credential) }, emptySchema);
          refresh();
        }, 'Passkey added.');
      }}>
        <Field label="Passkey name" name="name" maxLength={64} required />
        <Field label="Current password" name="password" type="password" autoComplete="current-password" required />
        <Field label="Authenticator code (if enabled)" name="code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} />
        <Button className="primary" disabled={action.pending}>Add passkey</Button>
      </form> : <Empty>Adding a passkey requires a supported browser and an HTTPS public URL or http://localhost.</Empty>}
    </>}</Data>
  </Section>;
}
