import { expect, test } from 'vitest';
import { breadcrumbs } from './breadcrumbs';

const pages = [{ path: '/', label: 'Overview' }, { path: '/blocklists', label: 'Blocklists' },
  { path: '/alerts', label: 'Alerts' }, { path: '/fleet', label: 'Fleet' }];

test('preserves parent links and names nested routes', () => {
  const params = new URLSearchParams();
  expect(breadcrumbs('/blocklists/destinations', params, pages)).toEqual([
    { path: '/', label: 'Workspace' }, pages[1], { path: '/blocklists/destinations', label: 'Delivery Destinations' },
  ]);
  expect(breadcrumbs('/alerts/ip/2001%3Adb8%3A%3A1', params, pages).at(-1)?.label).toBe('IP 2001:db8::1');
  expect(breadcrumbs('/fleet/edge-01', params, pages, 'Lab firewall').at(-1)?.label).toBe('Lab firewall');
  expect(breadcrumbs('/alerts/scenario', new URLSearchParams({ scenario: 'crowdsecurity/ssh-bf' }), pages).at(-1)?.label).toBe('crowdsecurity/ssh-bf');
});
