import { expect, test } from 'vitest';
import { alertReturn } from './alert-navigation';
import { isAddress, searchTargets } from './search';
import { rangedPath } from './time';

test('policy fields accept hosts and networks but not incomplete addresses', () => {
  for (const term of ['192.0.2.1', '192.0.2.0/24', '2001:db8::1', '2001:db8::/32']) expect(isAddress(term)).toBe(true);
  for (const term of ['192.0.', '192.0.2.1/33', '::/129', '', 'example.org']) expect(isAddress(term)).toBe(false);
});

test('cross-page navigation carries only the range and explicit destination filters', () => {
  const params = new URLSearchParams('view=signals&page=2&from=20&to=80&watcher=old');
  expect(rangedPath('/alerts', params, { watcher: 'edge 1' })).toEqual({
    pathname: '/alerts', search: 'from=20&to=80&watcher=edge+1',
  });
  expect(params.get('watcher')).toBe('old');
});

test('returns to the original investigation and isolates direct links', () => {
  const alertSearch = '?source=192.0.2.10&watcher=edge&scenario=ssh&view=signals&sort=oldest&page=3&from=1&to=2';
  const detail = new URLSearchParams('id=abc&machine=edge&from=1&to=2');
  expect(alertReturn({ alertSearch, listKey: 'key' }, detail).to).toEqual({ pathname: '/alerts', search: alertSearch });
  expect(alertReturn(null, detail).to).toEqual({ pathname: '/alerts', search: 'from=1&to=2' });
});

test('search resolves complete IPs and networks, never partial or invalid addresses', () => {
  expect(searchTargets(' 192.0.2.10 ', [], 'from=1')[0]).toMatchObject({ path: '/alerts/ip/192.0.2.10', search: 'from=1' });
  expect(searchTargets('2001:db8::1', [], '')[0]?.path).toBe('/alerts/ip/2001%3Adb8%3A%3A1');
  expect(searchTargets('192.0.2.0/24', [], 'to=99')[0]).toMatchObject({ path: '/alerts', search: 'to=99&source=192.0.2.0%2F24' });
  for (const term of ['192.0.', '10.0.0.999', '::/130', '']) expect(searchTargets(term, [], '')).toEqual([]);
});

test('engine lookup matches machine IDs and display names without mixing them up', () => {
  const engines = [{ Name: 'Home Gateway', Engine: 'edge-router' }];
  for (const term of ['EDGE', 'gateway']) expect(searchTargets(term, engines, '')[0]).toMatchObject({
    path: '/fleet/edge-router', label: 'Home Gateway', hint: 'edge-router',
  });
});
