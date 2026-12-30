export type Crumb = { path: string; label: string };

export function breadcrumbs(path: string, params: URLSearchParams, pages: readonly Crumb[], engineName?: string): Crumb[] {
  const [section, detail, entity] = path.split('/').slice(1);
  const page = pages.find(item => item.path === (section ? '/' + section : '/'));
  const root = { path: '/', label: 'Workspace' };
  if (!page) return [root, { path, label: 'Page Not Found' }];
  if (!detail) return [root, page];
  function decode(value: string) {
    try { return decodeURIComponent(value); } catch { return value; }
  }
  const name = section === 'fleet' ? engineName || decode(detail) :
    section === 'alerts' && detail === 'ip' && entity ? 'IP ' + decode(entity) :
    section === 'alerts' && detail === 'detail' ? 'Alert Detail' :
    section === 'alerts' && detail === 'scenario' ? params.get('scenario') || 'Scenario Detail' :
    section === 'blocklists' && detail === 'destinations' ? 'Delivery Destinations' : 'Page Not Found';
  return [root, page, { path, label: name }];
}
