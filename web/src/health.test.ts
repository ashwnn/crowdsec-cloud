import { expect, test } from 'vitest';
import { healthCounts, healthOrder } from './health';

test('counts heartbeats, excludes retired engines and prioritizes outages', () => {
  const devices = ['archived', 'Online', 'Unknown', 'Online', 'revoked', 'Offline', 'Unknown'].map(State => ({ State }));
  expect(healthCounts(devices)).toEqual({ online: 2, offline: 1, unknown: 2 });
  expect(devices.sort(healthOrder).map(item => item.State)).toEqual(
    ['Offline', 'Unknown', 'Unknown', 'Online', 'Online', 'archived', 'revoked']);
});
