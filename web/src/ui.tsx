import { useState } from 'react';
import type { ComponentProps, FormEvent, ReactNode } from 'react';
import { AlertCircle, ArrowUpRight, Database } from 'lucide-react';
import type { Query } from './api';
import { useNotify } from './toasts';

export function Button({ className, ...props }: ComponentProps<'button'>) {
  return <button className={['button', className].filter(Boolean).join(' ')} {...props} />;
}

export function Section({ title, hint, action, children }: { title: string; hint?: string; action?: ReactNode; children: ReactNode }) {
  return <section className="section">
    <div className="section-head"><div><h2>{title}</h2>{hint && <p>{hint}</p>}</div>{action}</div>
    {children}
  </section>;
}

export function PageHeading({ title, hint, action }: { title: string; hint: string; action?: ReactNode }) {
  return <header className="page-heading"><div><h1>{title}</h1><p>{hint}</p></div>{action}</header>;
}

export function Empty({ children = 'Nothing to show yet.' }: { children?: ReactNode }) {
  return <div className="empty"><Database size={19} aria-hidden="true" />{children}</div>;
}

export function Loading() {
  return <div className="loading" role="status" aria-label="Loading">
    <div className="skeleton h-12" /><div className="skeleton h-40" /><div className="skeleton h-20" />
  </div>;
}

export function Data<T>({ query, onRetry, children }: { query: Query<T>; onRetry?: () => void; children: (data: T) => ReactNode }) {
  if (query.state === 'pending') return <Loading />;
  if (query.state === 'error') return <div className="notice error" role="alert"><AlertCircle size={18} aria-hidden="true" />
    {query.error.message}{onRetry && <Button onClick={onRetry}>Retry</Button>}
  </div>;
  return children(query.data);
}

export function Table({ columns, children, ref, layout }: {
  columns: string[]; children: ReactNode; ref?: React.Ref<HTMLDivElement>; layout?: 'sources' | 'signals' | 'bouncers';
}) {
  return <div ref={ref} className="table-scroll" data-layout={layout}><table><thead><tr>
    {columns.map(column => <th key={column} scope="col">{column}</th>)}
  </tr></thead><tbody>{children}</tbody></table></div>;
}

export function Field({ label, hint, ...props }: ComponentProps<'input'> & { label: string; hint?: string }) {
  const [error, setError] = useState('');
  return <label className="field">{label}<input {...props}
    aria-invalid={error ? true : undefined}
    onBlur={event => {
      props.onBlur?.(event);
      setError(event.currentTarget.value ? event.currentTarget.validationMessage : '');
    }}
    onInvalid={event => { props.onInvalid?.(event); setError(event.currentTarget.validationMessage); }}
    onInput={event => {
      props.onInput?.(event);
      if (error) setError(event.currentTarget.validationMessage);
    }} />
    {hint && <span className="field-hint">{hint}</span>}
    {error && <span className="field-error">{error}</span>}
  </label>;
}

export function Spark({ points, width = 112, height = 28 }: { points: string; width?: number; height?: number }) {
  if (!points) return <span className="muted">—</span>;
  return <svg className="spark" width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden="true"><polyline points={points} /></svg>;
}

export function ExternalLink({ href, children }: { href: string; children: ReactNode }) {
  return <a className="text-link" href={href}>{children}<ArrowUpRight size={13} aria-hidden="true" /></a>;
}

export function fields(e: FormEvent<HTMLFormElement>) {
  const data: Record<string, string> = {};
  for (const [name, value] of new FormData(e.currentTarget)) {
    if (typeof value === 'string') data[name] = value;
  }
  return data;
}

export function useAction({ resetOnSuccess = false } = {}) {
  const [pending, setPending] = useState(false);
  const notify = useNotify();
  async function run(action: () => Promise<void>, message: string, onError?: (reason: string) => void) {
    setPending(true);
    try {
      await action();
      notify({ message, reset: resetOnSuccess });
    } catch (error) {
      const reason = error instanceof Error ? error.message : 'The operation failed.';
      if (onError) onError(reason);
      else notify({ message: reason, error: true });
    } finally {
      setPending(false);
    }
  }
  return { pending, run };
}

export const count = new Intl.NumberFormat();
