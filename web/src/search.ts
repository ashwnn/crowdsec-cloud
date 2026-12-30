import { z } from 'zod';

const address = z.union([z.ipv4(), z.ipv6()]);
const subnet = z.union([z.cidrv4(), z.cidrv6()]);

export function isAddress(value: string) {
  return address.safeParse(value).success || subnet.safeParse(value).success;
}

export function searchTargets(input: string, engines: readonly { Name: string; Engine: string }[], range: string) {
  const term = input.trim();
  if (!term) return [];
  const targets = engines.filter(({ Name, Engine }) =>
    [Name, Engine].some(value => value.toLowerCase().includes(term.toLowerCase()))
  ).map(({ Name, Engine }) => ({
    path: '/fleet/' + encodeURIComponent(Engine), search: range, label: Name, hint: Engine === Name ? 'Engine' : Engine,
  }));
  if (address.safeParse(term).success) {
    targets.unshift({ path: '/alerts/ip/' + encodeURIComponent(term), search: range, label: term, hint: 'Investigate IP' });
  } else if (subnet.safeParse(term).success) {
    const params = new URLSearchParams(range);
    params.set('source', term);
    targets.unshift({ path: '/alerts', search: params.toString(), label: term, hint: 'Filter alerts' });
  }
  return targets;
}
