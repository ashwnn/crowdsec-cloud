import { useLocation, useSearchParams } from 'react-router-dom';
import { z } from 'zod';
import { preserveRange } from './time';

const origin = z.object({ alertSearch: z.string(), listKey: z.string() });
const positions = new Map<string, { x: number; y: number; index: number }>();

export function alertReturn(state: unknown, params: URLSearchParams) {
  const result = origin.safeParse(state);
  const search = result.success ? result.data.alertSearch : preserveRange(params).toString();
  return { to: { pathname: '/alerts', search }, state: result.success ? result.data : undefined };
}

export function useAlertReturn() {
  const location = useLocation();
  const [params] = useSearchParams();
  return alertReturn(location.state, params);
}

export function useAlertLinks() {
  const location = useLocation();
  const back = useAlertReturn();
  if (location.pathname !== '/alerts') return { state: back.state };
  const key = location.key;
  return {
    state: { alertSearch: location.search, listKey: key },
    onClick(event: React.MouseEvent<HTMLAnchorElement>) {
      const table = event.currentTarget.closest('table');
      if (!table || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      const index = Array.from(table.querySelectorAll('a')).indexOf(event.currentTarget);
      positions.set(key, { index, x: table.parentElement?.scrollLeft ?? 0, y: window.scrollY });
      if (positions.size > 20) positions.delete(positions.keys().next().value ?? '');
    },
  };
}

// The table is mounted only after its paginated rows have arrived.
export function useRestoreResults() {
  const location = useLocation();
  const back = useAlertReturn();
  return (element: HTMLDivElement | null) => {
    if (!element || location.pathname !== '/alerts') return;
    const key = positions.has(location.key) ? location.key : back.state?.listKey;
    const saved = key && positions.get(key);
    if (!key || !saved) return;
    positions.delete(key);
    element.scrollLeft = saved.x;
    const target = element.querySelectorAll('a')[saved.index];
    const disclosure = target?.closest('details');
    if (disclosure) disclosure.open = true;
    target?.focus({ preventScroll: true });
    window.scrollTo(0, saved.y);
  };
}
