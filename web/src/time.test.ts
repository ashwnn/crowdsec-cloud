import { describe, expect, it } from 'vitest';
import { alertAge, preserveRange, rangeLabel, withPeriod } from './time';
import { overviewSchema } from './schema';

describe('time selection', () => {
  it('picks readable units and does not show negative ages for clock drift', () => {
    const relative = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
    expect(alertAge(5, 1000)).toBe(relative.format(0, 'second'));
    expect(alertAge(0, 59_000)).toBe(relative.format(-59, 'second'));
    expect(alertAge(0, 60_000)).toBe(relative.format(-1, 'minute'));
    expect(alertAge(0, 893 * 60_000)).toBe(relative.format(-14, 'hour'));
    expect(alertAge(0, 86_400_000)).toBe(relative.format(-1, 'day'));
  });

  it('restarts pagination when switching ranges', () => {
    const next = withPeriod(new URLSearchParams('page=8&view=signals'), 3600, 9000);
    expect(next.has('page')).toBe(false);
    expect(next.get('view')).toBe('signals');
  });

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
