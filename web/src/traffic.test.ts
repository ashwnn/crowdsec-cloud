import { expect, test } from 'vitest';
import { comparison, intervals, quantity, summarize, trafficSchema } from './traffic';

const data = trafficSchema.parse({
  range: { start: 1, end: 10800, step: 3600 }, tags: null, intents: null, truncated: false,
  trend: [{ Day: 0, Label: 'packet', Value: 9 }, { Day: 7200, Label: 'packet', Value: 0 }],
  previous: [{ Day: 0, Label: 'packet', Value: 12 }],
  totals: [
    { Machine: 'a', Bouncer: 'fw', Origin: '', Unit: 'packet', Dropped: 0, Processed: 53 },
    { Machine: 'a', Bouncer: 'fw', Origin: 'local', Unit: 'packet', Dropped: 6, Processed: 0 },
    { Machine: 'b', Bouncer: 'fw', Origin: 'local', Unit: 'packet', Dropped: 3, Processed: 32 },
  ],
});

test('combines processed and dropped counts by engine and bouncer without counting processed-only origins', () => {
  const summary = summarize(data, 'packet', false);
  expect(summary.origins).toEqual([['local', 9]]);
  expect(summary.bouncers).toMatchObject([{ machine: 'a', dropped: 6, processed: 53 }, { machine: 'b', dropped: 3, processed: 32 }]);
  expect(summary.previous).toBe(12);
});

test('keeps missing reports distinct from observed zeroes and excludes the end boundary', () => {
  const summary = summarize(data, 'packet', false);
  expect(intervals(data.range, summary.points).map(p => p.value)).toEqual([9, null, 0]);
  expect(summarize(data, 'request', false).points).toEqual([]);
  expect(comparison(0, undefined)).toBe('No baseline');
  expect(comparison(0, 0)).toBe('No change');
  expect(comparison(8, 0)).toBe('Up from zero');
});

test('estimates bytes only on request and never overrides a measured zero', () => {
  expect(summarize(data, 'byte', false).points).toEqual([]);
  const estimate = summarize(data, 'byte', true);
  expect(estimate).toMatchObject({ estimated: true, dropped: 4608, previous: 6144, origins: [['local', 4608]] });
  expect(quantity(estimate.previous ?? 0, 'byte')).toBe('6\u00a0KiB');
  const trend = [...data.trend, { Day: 0, Label: 'byte', Value: 0 }];
  expect(summarize({ ...data, trend }, 'byte', true)).toMatchObject({ estimated: false, dropped: 0, previous: undefined });
});
