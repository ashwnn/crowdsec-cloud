export const periods = [
  { label: 'Last hour', seconds: 3600 },
  { label: 'Last 6 hours', seconds: 21600 },
  { label: 'Last 24 hours', seconds: 86400 },
  { label: 'Last 7 days', seconds: 604800 },
  { label: 'Last 14 days', seconds: 1209600 },
  { label: 'Last 30 days', seconds: 2592000 },
  { label: 'Last 90 days', seconds: 7776000 },
] as const;

export function withPeriod(options: URLSearchParams, seconds: number, now: number) {
  const updated = new URLSearchParams(options);
  updated.delete('page');
  updated.set('from', String(now - seconds));
  updated.set('to', String(now));
  return updated;
}

export function preserveRange(options: URLSearchParams) {
  const updated = new URLSearchParams();
  for (const key of ['from', 'to']) {
    const value = options.get(key);
    if (value !== null) updated.set(key, value);
  }
  return updated;
}

export function rangedPath(pathname: string, params: URLSearchParams, extra: Record<string, string> = {}) {
  const search = preserveRange(params);
  for (const [key, value] of Object.entries(extra)) search.set(key, value);
  return { pathname, search: search.toString() };
}

export function rangeLabel(options: URLSearchParams) {
  const to = options.get('to'), from = options.get('from');
  if (!to || !from) return 'Last 24 hours';
  const seconds = Number(to) - Number(from);
  return periods.find(period => period.seconds === seconds)?.label ?? 'Custom range';
}

const relative = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });

export function alertAge(timestamp: number, now = Date.now()) {
  const seconds = Math.max(0, Math.floor(now / 1000) - timestamp);
  if (seconds >= 86400) return relative.format(-Math.floor(seconds / 86400), 'day');
  if (seconds >= 3600) return relative.format(-Math.floor(seconds / 3600), 'hour');
  if (seconds >= 60) return relative.format(-Math.floor(seconds / 60), 'minute');
  return relative.format(-seconds, 'second');
}
