import { useEffect, useLayoutEffect, useState } from 'react';
import type { ReactNode } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import * as Dropdown from '@radix-ui/react-dropdown-menu';
import { Activity, ArrowDownToLine, ArrowRight, Bell, CalendarClock, Check, ChevronDown, CircleHelp, GitFork, HeartPulse, LayoutGrid,
  ListChecks, LogOut, Menu, Monitor, Moon, RadioTower, Search, Server, Settings2, Shield, ShieldOff, Sun, SunMoon, TrendingUp, X } from 'lucide-react';
import logo from './logo.webp';
import { Link, NavLink, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery } from './api';
import type { Session } from './api';
import { breadcrumbs } from './breadcrumbs';
import { engineSchema, stackSchema } from './schema';
import { searchTargets } from './search';
import { useAlertReturn } from './alert-navigation';
import { Button, useAction } from './ui';
import { periods, preserveRange, rangeLabel, withPeriod } from './time';

const pages = [
  { path: '/', label: 'Overview', icon: LayoutGrid, group: 'Workspace' },
  { path: '/alerts', label: 'Alerts', icon: Activity, group: 'Workspace' },
  { path: '/remediation', label: 'Remediation Metrics', icon: Shield, group: 'Workspace' },
  { path: '/attack-surges', label: 'Attack Surges', icon: TrendingUp, group: 'Workspace' },
  { path: '/fleet', label: 'Fleet', icon: Server, group: 'Infrastructure' },
  { path: '/stack-health', label: 'Stack Health', icon: HeartPulse, group: 'Infrastructure' },
  { path: '/topology', label: 'Topology', icon: GitFork, group: 'Infrastructure' },
  { path: '/decisions', label: 'Decisions', icon: ShieldOff, group: 'Policy' },
  { path: '/allowlists', label: 'Allowlists', icon: ListChecks, group: 'Policy' },
  { path: '/blocklists', label: 'Blocklists', icon: ArrowDownToLine, group: 'Policy' },
  { path: '/blocklists/destinations', label: 'Delivery Destinations', icon: RadioTower, group: 'Policy' },
  { path: '/notification-rules', label: 'Notification Rules', icon: Bell, group: 'Settings' },
  { path: '/settings', label: 'Settings', icon: Settings2, group: 'Settings' },
  { path: '/security', label: 'Account Security', icon: Shield, group: 'Settings' },
] as const;

const shortcuts = ['/', '/alerts', '/remediation', '/fleet'];
const adminPages = ['/settings', '/notification-rules', '/blocklists/destinations'];
const keywords: Record<string, string> = {
  '/fleet': 'agents engines machines', '/settings': 'users tokens audit', '/security': 'password passkeys totp',
  '/decisions': 'ban unban', '/allowlists': 'trusted exemptions', '/blocklists': 'feeds import',
  '/remediation': 'drops packets bytes requests', '/notification-rules': 'webhooks discord slack email',
};

const appearances = [
  { value: 'system', label: 'System', icon: Monitor },
  { value: 'light', label: 'Light', icon: Sun },
  { value: 'dark', label: 'Dark', icon: Moon },
] as const;

type Appearance = typeof appearances[number]['value'];

function getAppearance(): Appearance {
  const stored = localStorage.getItem('cc-appearance');
  return stored === 'light' || stored === 'dark' ? stored : 'system';
}

export function Brand() {
  return <div className="brand"><img className="brand-icon" src={logo} width={35} height={35} alt="" />
    <strong>CrowdSec Cloud</strong></div>;
}

export function Shell({ session, children, onSignOut }: { session: Session; children: ReactNode; onSignOut: () => Promise<void> }) {
  const [palette, setPalette] = useState(false), [mobile, setMobile] = useState(false);
  const [appearance, setAppearance] = useState(getAppearance);
  const [params, setParams] = useSearchParams();
  const location = useLocation();
  const range = preserveRange(params).toString();
  const allowed = pages.filter(page => !adminPages.includes(page.path) || session.role === 'admin');
  const back = useAlertReturn();
  function target(path: string) {
    if (path === '/alerts' && location.pathname.startsWith('/alerts/')) return back;
    return { to: { pathname: path, search: location.pathname === path && !params.has('feed') ? location.search : range } };
  }
  const primary = allowed.find(item => item.path === '/' + (location.pathname.split('/')[1] ?? ''));
  const crumbs = breadcrumbs(location.pathname, params, allowed);
  const action = useAction({ resetOnSuccess: true });
  const label = crumbs.at(-1)?.label ?? 'Overview';
  useEffect(() => { document.title = label + ' · CrowdSec Cloud'; }, [label]);
  useLayoutEffect(() => {
    window.scrollTo(0, 0);
    document.getElementById('workspace')?.focus({ preventScroll: true });
  }, [location.pathname]);
  const timed = ['/', '/alerts', '/alerts/scenario', '/remediation'].includes(location.pathname) || location.pathname.startsWith('/alerts/ip/');
  useEffect(() => {
    document.documentElement.dataset.theme = appearance;
    localStorage.setItem('cc-appearance', appearance);
  }, [appearance]);
  useEffect(() => {
    function shortcut(event: KeyboardEvent) {
      if (!document.querySelector('[role="dialog"]:not(.palette), [role="alertdialog"]') &&
          (event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPalette(open => !open);
      }
    }
    window.addEventListener('keydown', shortcut);
    return () => window.removeEventListener('keydown', shortcut);
  }, []);
  const navigation = <nav aria-label="Workspace">
    {[...new Set(allowed.map(page => page.group))].map(group => <div className="nav-group" key={group}>
      <p>{group}</p>{allowed.filter(page => page.group === group).map(({ path, label, icon: Icon }) =>
        <NavLink key={path} end={path === '/' || path === '/blocklists'} {...target(path)} onClick={() => setMobile(false)}>
          <Icon size={16} aria-hidden="true" />{label}
        </NavLink>)}
    </div>)}
  </nav>;
  return <div className="app-shell">
    <a className="skip-link" href="#workspace">Skip to content</a>
    <aside className="sidebar"><Link to={{ pathname: '/', search: range }} className="brand-link"><Brand /></Link>
      {navigation}
    </aside>
    <div className="main-frame">
      <header className="topbar">
        <Breadcrumb path={location.pathname} params={params} pages={allowed} group={primary?.group ?? 'Workspace'} />
        <div className="top-actions">
          <Button className="search-trigger" aria-label="Open command palette" onClick={() => setPalette(true)}><Search size={16} aria-hidden="true" /><span>Search</span><kbd>{/Mac|iPhone|iPad/.test(navigator.platform) ? '⌘' : 'Ctrl'} K</kbd></Button>
          {timed && <Dropdown.Root modal={false}>
            <Dropdown.Trigger asChild><Button className="range-trigger"><CalendarClock size={16} aria-hidden="true" />{rangeLabel(params)}<ChevronDown size={13} aria-hidden="true" /></Button></Dropdown.Trigger>
            <Dropdown.Portal><Dropdown.Content className="menu" align="end" sideOffset={7}>
              <Dropdown.Label>Time range</Dropdown.Label>
              {periods.map(period => <Dropdown.Item key={period.seconds} onSelect={() => setParams(withPeriod(params, period.seconds, Math.floor(Date.now() / 1000)), { state: location.state })}>
                {period.label}{rangeLabel(params) === period.label && <Check className="menu-indicator" size={14} aria-hidden="true" />}</Dropdown.Item>)}
            </Dropdown.Content></Dropdown.Portal>
          </Dropdown.Root>}
          <Dropdown.Root modal={false}>
            <Dropdown.Trigger asChild><Button className="avatar" aria-label={'Account: ' + session.name}>{session.name.slice(0, 2).toUpperCase()}</Button></Dropdown.Trigger>
            <Dropdown.Portal><Dropdown.Content className="menu" align="end" sideOffset={7}>
              <Dropdown.Label><strong>{session.name}</strong><span className="account-role">{session.role === 'admin' ? 'Administrator' : 'Viewer'}</span></Dropdown.Label>
              <Dropdown.Item asChild><Link {...target('/security')}><Shield size={15} aria-hidden="true" />Account Security</Link></Dropdown.Item>
              <Dropdown.Separator />
              <Dropdown.Label className="appearance-label"><SunMoon size={15} aria-hidden="true" /> Appearance</Dropdown.Label>
              <Dropdown.RadioGroup value={appearance} onValueChange={value => { if (value === 'system' || value === 'dark' || value === 'light') setAppearance(value); }}>
                {appearances.map(({ value, label, icon: Icon }) => <Dropdown.RadioItem key={value} value={value}>
                  <Icon size={15} aria-hidden="true" />{label}<Dropdown.ItemIndicator className="menu-indicator"><Check size={14} aria-hidden="true" /></Dropdown.ItemIndicator>
                </Dropdown.RadioItem>)}
              </Dropdown.RadioGroup>
              <Dropdown.Separator />
              <Dropdown.Item onSelect={() => void action.run(onSignOut, 'Signed out.')}><LogOut size={15} aria-hidden="true" />Sign out</Dropdown.Item>
            </Dropdown.Content></Dropdown.Portal>
          </Dropdown.Root>
        </div>
      </header>
      <main id="workspace" className="workspace" tabIndex={-1}>{children}</main>
    </div>
    <nav className="mobile-tabs" aria-label="Quick navigation">
      {allowed.filter(page => shortcuts.includes(page.path)).map(({ path, label, icon: Icon }) =>
        <NavLink key={path} end={path === '/'} {...target(path)}><Icon size={19} aria-hidden="true" />
          {path === '/remediation' ? 'Metrics' : label}</NavLink>)}
      <Dialog.Root open={mobile} onOpenChange={setMobile}>
        <Dialog.Trigger aria-label="Open navigation" data-active={!shortcuts.includes(primary?.path ?? '')}>
          <Menu size={19} aria-hidden="true" />More
        </Dialog.Trigger>
        <Dialog.Portal><Dialog.Overlay className="overlay drawer-shade" /><Dialog.Content className="mobile-menu">
          <Dialog.Title className="sr-only">Workspace Navigation</Dialog.Title><Dialog.Description className="sr-only">Choose a workspace page.</Dialog.Description>
          <Brand /><Dialog.Close className="button icon-button close" aria-label="Close navigation"><X size={18} /></Dialog.Close>{navigation}
        </Dialog.Content></Dialog.Portal>
      </Dialog.Root>
    </nav>
    {palette && <CommandPalette onOpenChange={setPalette} pages={allowed} range={range} />}
  </div>;
}

function Breadcrumb(props: {
  path: string; params: URLSearchParams; pages: readonly typeof pages[number][]; group: typeof pages[number]['group'];
}) {
  const engine = /^\/fleet\/([^/]+)$/.exec(props.path)?.[1];
  return engine ? <EngineBreadcrumb engine={engine} {...props} /> : <CrumbMenu {...props} />;
}

type CrumbProps = Parameters<typeof Breadcrumb>[0];

function EngineBreadcrumb({ engine, ...props }: CrumbProps & { engine: string }) {
  const { query } = useQuery('fleet/' + engine, engineSchema);
  return <CrumbMenu {...props} engineName={query.state === 'ready' ? query.data.name : undefined} />;
}

function CrumbMenu({ path, params, pages: available, group, engineName }: CrumbProps & { engineName?: string }) {
  const back = useAlertReturn();
  const crumbs = breadcrumbs(path, params, available, engineName);
  const last = crumbs.at(-1);
  const range = preserveRange(params).toString();
  const siblings = available.filter(page => page.group === group && page.path !== path);
  return <nav className="breadcrumb" aria-label="Breadcrumb">
    {crumbs.slice(0, -1).map((item, i) => <span className="crumb-parent" key={i}>
      <Link {...(item.path === '/alerts' ? back : { to: { pathname: item.path, search: range } })} title={item.label}>{item.label}</Link><span className="slash" aria-hidden="true">/</span>
    </span>)}
    {siblings.length === 0 ? <span className="strong" aria-current="page">{last?.label}</span> : <Dropdown.Root modal={false}>
      <Dropdown.Trigger asChild><Button className="crumb-current" aria-current="page" title={last?.label}><span>{last?.label}</span><ChevronDown size={13} aria-hidden="true" /></Button></Dropdown.Trigger>
      <Dropdown.Portal><Dropdown.Content className="menu" align="start" sideOffset={7}>
        <Dropdown.Label>{group} pages</Dropdown.Label>
        {siblings.map(item => <Dropdown.Item key={item.path} asChild><Link {...(item.path === '/alerts' && path.startsWith('/alerts/') ? back :
          { to: { pathname: item.path, search: range } })}>{item.label}</Link></Dropdown.Item>)}
      </Dropdown.Content></Dropdown.Portal>
    </Dropdown.Root>}
  </nav>;
}

function CommandPalette({ onOpenChange, pages: items, range }: {
  onOpenChange: (open: boolean) => void; pages: readonly typeof pages[number][]; range: string;
}) {
  const [term, setTerm] = useState(''), [active, setActive] = useState(0);
  const { query } = useQuery('stack-health', stackSchema);
  const navigate = useNavigate();
  const location = useLocation();
  const back = useAlertReturn();
  const pages = items.map(item => ({ ...item, hint: item.group, search: range }));
  const results = searchTargets(term, query.state === 'ready' ? query.data.engines : [], range);
  const matches = [
    ...pages.filter(item => `${item.label} ${keywords[item.path] ?? ''}`.toLowerCase().includes(term.trim().toLowerCase())),
    ...results.map(item => ({ ...item, icon: item.path.startsWith('/fleet/') ? Server : Search })),
  ];
  const selected = matches[active];
  function go({ path, search }: { path: string; search: string }) {
    if (path === '/alerts' && search === range && location.pathname.startsWith('/alerts/')) {
      void navigate(back.to, { state: back.state });
    } else void navigate({ pathname: path, search });
    onOpenChange(false);
  }
  return <Dialog.Root open onOpenChange={onOpenChange}>
    <Dialog.Portal><Dialog.Overlay className="overlay" /><Dialog.Content className="palette">
      <Dialog.Title className="sr-only">Command Palette</Dialog.Title><Dialog.Description className="sr-only">Use arrow keys to select and Enter to open.</Dialog.Description>
      <div className="palette-input"><Search size={20} aria-hidden="true" /><input value={term} aria-label="Search pages, engines, IPs or CIDRs"
        placeholder="Page, engine, IP or CIDR…" aria-controls="command-results" role="combobox" aria-expanded="true"
        aria-activedescendant={selected ? 'command-' + active : undefined} spellCheck={false} autoComplete="off"
        onChange={event => { setTerm(event.target.value); setActive(0); document.getElementById('command-results')?.scrollTo(0, 0); }}
        onKeyDown={event => {
          if (event.nativeEvent.isComposing) return;
          if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            event.preventDefault();
            const next = matches.length ? (active + (event.key === 'ArrowDown' ? 1 : matches.length - 1)) % matches.length : 0;
            setActive(next);
            document.getElementById('command-' + next)?.scrollIntoView({ block: 'nearest' });
          } else if (event.key === 'Enter' && selected) go(selected);
        }} /><kbd>Esc</kbd></div>
      <div id="command-results" className="palette-results" role="listbox" aria-label="Search results">
        {matches.map(({ path, label, hint, icon: Icon, search }, index) => <button type="button" key={path + '?' + search} id={'command-' + index}
          role="option" aria-selected={active === index} tabIndex={-1} className={active === index ? 'selected' : ''}
          onPointerMove={event => { if (event.pointerType === 'mouse') setActive(index); }} onClick={() => go({ path, search })}>
          <Icon size={16} aria-hidden="true" />{label}<small>{hint}</small><ArrowRight size={14} aria-hidden="true" />
        </button>)}
      </div>
      {matches.length === 0 && <p className="empty" role="status"><CircleHelp size={18} aria-hidden="true" />
        {query.state === 'pending' ? 'Checking engines…' : query.state === 'error' ? 'Engine search unavailable.' : 'No match. Try an engine name, full IP or CIDR.'}</p>}
    </Dialog.Content></Dialog.Portal>
  </Dialog.Root>;
}
