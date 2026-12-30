import { useState } from 'react';
import type { ComponentProps, FormEvent, ReactNode } from 'react';
import { AlertCircle, ArrowUpRight, CircleCheck, Database } from 'lucide-react';
import type { Query } from './api';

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

export function Feedback({ message, error = false }: { message: string; error?: boolean }) {
  const Icon = error ? AlertCircle : CircleCheck;
  return <div className={'notice ' + (error ? 'error' : 'success')} role={error ? 'alert' : 'status'}>
    <Icon size={18} aria-hidden="true" />{message}
  </div>;
}

export function Table({ columns, children }: { columns: string[]; children: ReactNode }) {
  return <div className="table-scroll"><table><thead><tr>
    {columns.map(column => <th key={column} scope="col">{column}</th>)}
  </tr></thead><tbody>{children}</tbody></table></div>;
}

export function Field({ label, ...props }: ComponentProps<'input'> & { label: string }) {
  return <label className="field">{label}<input {...props} /></label>;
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

export function useAction() {
  const [pending, setPending] = useState(false);
  const [feedback, setFeedback] = useState<{ message: string; error?: boolean } | null>(null);
  async function run(action: () => Promise<void>, message: string) {
    setPending(true);
    setFeedback(null);
    try {
      await action();
      setFeedback({ message });
    } catch (error) {
      setFeedback({ message: error instanceof Error ? error.message : 'The operation failed.', error: true });
    } finally {
      setPending(false);
    }
  }
  return { pending, feedback, run };
}

export const count = new Intl.NumberFormat();
