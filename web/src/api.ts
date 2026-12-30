import { useCallback, useEffect, useState } from 'react';
import { z } from 'zod';

const errorBody = z.object({ message: z.string() });
export const sessionSchema = z.object({ name: z.string(), role: z.enum(['admin', 'viewer']), csrf: z.string() });
export type Session = z.infer<typeof sessionSchema>;

export class RequestError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
    this.name = 'RequestError';
  }
}

export async function request<S extends z.ZodType>(path: string, schema: S, options?: RequestInit): Promise<z.output<S>> {
  const res = await fetch('/api/console/' + path, options);
  const body: unknown = res.status === 204 ? undefined : await res.json();
  if (!res.ok) {
    const parsed = errorBody.safeParse(body);
    throw new RequestError(res.status, parsed.success ? parsed.data.message : 'The request did not complete.');
  }
  const parsed = schema.safeParse(body);
  if (!parsed.success) throw new Error('The control plane returned an unexpected response.');
  return parsed.data;
}

export function send<S extends z.ZodType>(path: string, csrf: string, fields: Record<string, unknown>, schema: S) {
  return request(path, schema, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: JSON.stringify(fields),
  });
}

export type Query<T> = { state: 'pending' } | { state: 'ready'; data: T } | { state: 'error'; error: Error };

export function useQuery<S extends z.ZodType>(path: string, schema: S) {
  const [query, set] = useState<Query<z.output<S>>>({ state: 'pending' });
  const [revision, setRevision] = useState(0);
  const refresh = useCallback(() => setRevision(n => n + 1), []);
  useEffect(() => {
    const controller = new AbortController();
    set({ state: 'pending' });
    request(path, schema, { signal: controller.signal }).then(
      data => { if (!controller.signal.aborted) set({ state: 'ready', data }); },
      (error: unknown) => {
        if (!controller.signal.aborted) set({ state: 'error', error: error instanceof Error ? error : new Error('Unable to load.') });
      },
    );
    return () => controller.abort();
  }, [path, revision, schema]);
  return { query, refresh };
}
