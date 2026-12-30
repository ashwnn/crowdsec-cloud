import { z } from 'zod';
import { rows } from './schema';

export const units = ['packet', 'request', 'byte'] as const;
export type Unit = typeof units[number];
export const labels = { packet: 'Packets', request: 'Requests', byte: 'Bytes' };
const point = z.object({ Day: z.number(), Label: z.string(), Value: z.number() });
const total = z.object({ Machine: z.string(), Bouncer: z.string(), Origin: z.string(),
  Unit: z.enum(units), Dropped: z.number(), Processed: z.number() });
export const trafficSchema = z.object({
  range: z.object({ start: z.number(), end: z.number(), step: z.union([z.literal(300), z.literal(3600), z.literal(86400)]) }),
  tags: rows(z.string()), totals: rows(total), truncated: z.boolean(),
  trend: rows(point), previous: rows(point), intents: rows(point),
});
export type Traffic = z.infer<typeof trafficSchema>;

const number = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 });
export const share = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 1 });
const change = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 1, signDisplay: 'exceptZero' });

export function quantity(value: number, unit: Unit) {
  if (unit !== 'byte') return number.format(value);
  const suffixes = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
  let index = 0;
  while (value >= 1024 && index < suffixes.length - 1) {
    value /= 1024;
    index++;
  }
  return `${number.format(value)}\u00a0${suffixes[index]}`;
}

export function comparison(current: number, previous: number | undefined) {
  if (previous === undefined) return 'No baseline';
  if (previous === 0) return current === 0 ? 'No change' : 'Up from zero';
  return change.format((current - previous) / previous);
}

export function rank(entries: readonly { Label: string; Value: number }[]) {
  const sums = new Map<string, number>();
  for (const { Label, Value } of entries) sums.set(Label, (sums.get(Label) ?? 0) + Value);
  return [...sums].filter(([, value]) => value > 0).sort((a, b) => b[1] - a[1]);
}

export function summarize(data: Traffic, unit: Unit, estimate: boolean) {
  const estimated = estimate && unit === 'byte' && !data.trend.some(p => p.Label === 'byte');
  const counter = estimated ? 'packet' : unit;
  const factor = estimated ? 512 : 1;
  const points = data.trend.filter(p => p.Label === counter).map(p => ({ timestamp: p.Day, value: p.Value * factor }));
  const dropped = points.reduce((sum, p) => sum + p.value, 0);
  const previous = data.previous.find(p => p.Label === counter)?.Value;
  const totals = data.totals.filter(row => row.Unit === counter);
  const origins = rank(totals.map(row => ({ Label: row.Origin || 'Unattributed', Value: row.Dropped * factor })));
  const bouncers = new Map<string, { machine: string; name: string; dropped: number; processed: number; sources: string[] }>();
  for (const row of totals) {
    const key = JSON.stringify([row.Machine, row.Bouncer]);
    const item = bouncers.get(key) ?? { machine: row.Machine, name: row.Bouncer, dropped: 0, processed: 0, sources: [] };
    item.dropped += row.Dropped * factor;
    item.processed += row.Processed * factor;
    if (row.Dropped > 0) item.sources.push(`${row.Origin || 'Unattributed'}: ${quantity(row.Dropped * factor, unit)}`);
    bouncers.set(key, item);
  }
  return { unit, estimated, points, dropped, previous: previous === undefined ? undefined : previous * factor, origins,
    bouncers: [...bouncers.values()].sort((a, b) => b.dropped - a.dropped) };
}

export function intervals(range: Traffic['range'], points: readonly { timestamp: number; value: number }[]) {
  const { start, end, step } = range;
  const first = Math.floor(start / step) * step;
  const observed = new Map(points.map(p => [p.timestamp, p.value]));
  return Array.from({ length: Math.min(91, Math.ceil((end - first) / step)) }, (_, i) => {
    const timestamp = first + i * step;
    return { timestamp, value: observed.get(timestamp) ?? null };
  });
}
