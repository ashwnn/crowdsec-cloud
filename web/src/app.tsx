import { lazy, Suspense, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { Link, Navigate, Route, Routes } from 'react-router-dom';
import { z } from 'zod';
import { LockKeyhole } from 'lucide-react';
import { RequestError, send, sessionSchema, useQuery, request } from './api';
import { Shell, Brand } from './shell';
import { Button, Data, Feedback, Field, Loading, PageHeading, useAction, fields } from './ui';
import { emptySchema } from './schema';
import { canUsePasskeys, signInWithPasskey } from './passkeys';

const Overview = lazy(() => import('./investigate').then(m => ({ default: m.Overview })));
const Alerts = lazy(() => import('./investigate').then(m => ({ default: m.Alerts })));
const AlertIP = lazy(() => import('./investigate').then(m => ({ default: m.AlertIP })));
const AlertDetail = lazy(() => import('./alert-detail').then(m => ({ default: m.AlertDetail })));
const ScenarioDetail = lazy(() => import('./alert-detail').then(m => ({ default: m.ScenarioDetail })));
const TopologyPage = lazy(() => import('./investigate').then(m => ({ default: m.TopologyPage })));
const Fleet = lazy(() => import('./operations').then(m => ({ default: m.Fleet })));
const Policies = lazy(() => import('./operations').then(m => ({ default: m.Policies })));
const Feeds = lazy(() => import('./operations').then(m => ({ default: m.Feeds })));
const Settings = lazy(() => import('./settings').then(m => ({ default: m.Settings })));
const Security = lazy(() => import('./settings').then(m => ({ default: m.Security })));
const EngineDetail = lazy(() => import('./engine').then(m => ({ default: m.EngineDetail })));
const Remediation = lazy(() => import('./remediation').then(m => ({ default: m.Remediation })));
const AttackSurges = lazy(() => import('./remediation').then(m => ({ default: m.AttackSurges })));
const StackHealth = lazy(() => import('./remediation').then(m => ({ default: m.StackHealth })));
const Notifications = lazy(() => import('./notifications').then(m => ({ default: m.Notifications })));
const Destinations = lazy(() => import('./destinations').then(m => ({ default: m.Destinations })));

const challengeSchema = z.object({ csrf: z.string(), passkeys: z.boolean() });

export function App() {
  const { query, refresh } = useQuery('session', sessionSchema);
  if (query.state === 'pending') return <main className="boot"><Loading /></main>;
  if (query.state === 'error') {
    if (query.error instanceof RequestError && query.error.status === 401) return <Login onSignedIn={refresh} />;
    return <main className="boot"><Data query={query} onRetry={refresh}>{() => null}</Data></main>;
  }
  const session = query.data;
  const isAdmin = session.role === 'admin';
  return <Shell session={session} onSignOut={async () => { await send('logout', session.csrf, {}, emptySchema); refresh(); }}>
    <Suspense fallback={<Loading />}><Routes>
      <Route index element={<Overview />} />
      <Route path="login" element={<Navigate to="/" replace />} />
      <Route path="alerts" element={<Alerts />} />
      <Route path="alerts/ip/:ip" element={<AlertIP />} />
      <Route path="alerts/detail" element={<AlertDetail />} />
      <Route path="alerts/scenario" element={<ScenarioDetail />} />
      <Route path="fleet" element={<Fleet session={session} />} />
      <Route path="fleet/:id" element={<EngineDetail session={session} />} />
      <Route path="decisions" element={<Policies page="decisions" session={session} />} />
      <Route path="allowlists" element={<Policies page="allowlists" session={session} />} />
      <Route path="blocklists" element={<Feeds session={session} />} />
      <Route path="blocklists/destinations" element={isAdmin ? <Destinations session={session} /> : <Navigate to="/blocklists" replace />} />
      <Route path="topology" element={<TopologyPage />} />
      <Route path="remediation" element={<Remediation />} />
      <Route path="notification-rules" element={isAdmin ? <Notifications session={session} /> : <Navigate to="/" replace />} />
      <Route path="attack-surges" element={<AttackSurges />} />
      <Route path="stack-health" element={<StackHealth />} />
      <Route path="settings" element={isAdmin ? <Settings session={session} onSignedOut={refresh} /> : <Navigate to="/" replace />} />
      <Route path="security" element={<Security session={session} onSignedOut={refresh} />} />
      <Route path="*" element={<><PageHeading title="Page Not Found" hint="The requested workspace page does not exist." />
        <Link className="button" to="/">Back to overview</Link></>} />
    </Routes></Suspense>
  </Shell>;
}

function Login({ onSignedIn }: { onSignedIn: () => void }) {
  const action = useAction();
  const [showCode, setShowCode] = useState(false);
  const [passkeys, setPasskeys] = useState(false);
  useEffect(() => { document.title = 'Sign in · CrowdSec Cloud'; }, []);
  useEffect(() => {
    if (!canUsePasskeys()) return;
    const controller = new AbortController();
    void request('login', challengeSchema, { signal: controller.signal }).then(data => setPasskeys(data.passkeys), () => {});
    return () => controller.abort();
  }, []);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = fields(event);
    const submitter = (event.nativeEvent as SubmitEvent).submitter as HTMLButtonElement | null;
    const mode = submitter?.value;
    void action.run(async () => {
      const challenge = await request('login', challengeSchema);
      if (mode === 'passwordless' || mode === 'second-factor') await signInWithPasskey(challenge.csrf, mode, values);
      else await send('login', challenge.csrf, values, emptySchema);
      onSignedIn();
    }, 'Signed in.');
  }
  return <main className="login-layout">
    <section className="login-intro"><Brand /><div className="login-illustration" aria-hidden="true">
      <div /><div /><div /><div /><LockKeyhole size={30} />
    </div><p className="eyebrow">Private control plane</p><h1>Security, on Your Terms.</h1>
      <p>Monitor your engines, investigate alerts, and manage remediation from your own infrastructure.</p></section>
    <section className="login-form"><div>
      <p className="eyebrow">Workspace access</p><h2>Sign In</h2><p>Use your local account to open the console.</p>
      <form className="form-stack" onSubmit={submit}>
        <Field label="Username" name="username" autoComplete="username" maxLength={32} required />
        <Field label="Password" name="password" type="password" autoComplete="current-password" required />
        {showCode ? <Field label="Authenticator code" name="code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} /> :
          <button className="text-link" type="button" onClick={() => setShowCode(true)}>Use an authenticator code</button>}
        {action.feedback && <Feedback {...action.feedback} />}
        <Button className="primary" disabled={action.pending}>{action.pending ? 'Signing in…' : 'Sign in'}</Button>
        {passkeys && <>
          <Button value="passwordless" formNoValidate disabled={action.pending}>Sign in with a passkey</Button>
          <Button value="second-factor" disabled={action.pending}>Use password and passkey</Button>
        </>}
      </form>
    </div></section>
  </main>;
}
