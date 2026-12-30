export const periods = [
  { label: 'Last hour', seconds: 3600 },
  { label: 'Last 6 hours', seconds: 21600 },
  { label: 'Last 24 hours', seconds: 86400 },
  { label: 'Last 7 days', seconds: 604800 },
  { label: 'Last 30 days', seconds: 2592000 },
] as const;

export function withPeriod(options: URLSearchParams, seconds: number, now: number) {
  const updated = new URLSearchParams(options);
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

export function rangeLabel(options: URLSearchParams) {
  const to = options.get('to'), from = options.get('from');
  if (!to || !from) return 'Last 24 hours';
  const seconds = Number(to) - Number(from);
  return periods.find(period => period.seconds === seconds)?.label ?? 'Custom range';
}
