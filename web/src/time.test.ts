import { describe, expect, it } from 'vitest';
import { preserveRange, rangeLabel, withPeriod } from './time';
import { overviewSchema } from './schema';

describe('time selection', () => {
  it('preserves local filters when changing time and drops them when navigating', () => {
    const original = new URLSearchParams({ scenario: 'ssh-bf' });
    const next = withPeriod(original, 3600, 9000);
    expect(next.toString()).toBe('scenario=ssh-bf&from=5400&to=9000');
    expect(preserveRange(next).toString()).toBe('from=5400&to=9000');
    expect(original.toString()).toBe('scenario=ssh-bf');
    expect(rangeLabel(next)).toBe('Last hour');
  });

  it('describes URL ranges created by brushing', () => {
    expect(rangeLabel(new URLSearchParams('from=7700&to=9000'))).toBe('Custom range');
    expect(rangeLabel(new URLSearchParams())).toBe('Last 24 hours');
  });
});

describe('console boundary', () => {
  it('does not accept an incomplete overview response', () => {
    expect(overviewSchema.safeParse({ stats: {}, range: { start: 1, end: 2, step: 1 } }).success).toBe(false);
  });
});
