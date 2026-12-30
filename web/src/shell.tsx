import { useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import * as Dropdown from '@radix-ui/react-dropdown-menu';
import { Activity, ArrowDownToLine, ArrowRight, CalendarClock, Check, ChevronDown, CircleHelp, GitFork, LayoutGrid,
  ListChecks, LogOut, Menu, Monitor, Moon, Search, Server, Settings2, Shield, ShieldOff, Sun, SunMoon, X } from 'lucide-react';
import logo from './logo.webp';
import { Link, NavLink, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery } from './api';
import type { Session } from './api';
import { breadcrumbs } from './breadcrumbs';
import { engineSchema } from './schema';
import { Button, Feedback, useAction } from './ui';
import { periods, preserveRange, rangeLabel, withPeriod } from './time';

const pages = [
  { path: '/', label: 'Overview', icon: LayoutGrid, group: 'Workspace' },
  { path: '/alerts', label: 'Alerts', icon: Activity, group: 'Workspace' },
  { path: '/fleet', label: 'Fleet', icon: Server, group: 'Workspace' },
  { path: '/topology', label: 'Topology', icon: GitFork, group: 'Workspace' },
  { path: '/remediation', label: 'Remediation Metrics', icon: Shield, group: 'Workspace' },
  { path: '/attack-surges', label: 'Attack Surges', icon: Activity, group: 'Workspace' },
  { path: '/stack-health', label: 'Stack Health', icon: Server, group: 'Workspace' },
  { path: '/decisions', label: 'Decisions', icon: ShieldOff, group: 'Policy' },
  { path: '/allowlists', label: 'Allowlists', icon: ListChecks, group: 'Policy' },
  { path: '/blocklists', label: 'Blocklists', icon: ArrowDownToLine, group: 'Policy' },
  { path: '/settings', label: 'Settings', icon: Settings2, group: 'Workspace Admin' },
  { path: '/notification-rules', label: 'Notification Rules', icon: Activity, group: 'Workspace Admin' },
  { path: '/security', label: 'Account Security', icon: Shield, group: 'Workspace Admin' },
] as const;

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
  const allowed = pages.filter(page => !['/settings', '/notification-rules'].includes(page.path) || session.role === 'admin');
  const primary = allowed.find(item => item.path === '/' + (location.pathname.split('/')[1] ?? ''));
  const crumbs = breadcrumbs(location.pathname, params, allowed);
  const action = useAction();
  const label = crumbs.at(-1)?.label ?? 'Overview';
  useEffect(() => { document.title = label + ' · CrowdSec Cloud'; }, [label]);
  useEffect(() => {
    document.documentElement.dataset.theme = appearance;
    localStorage.setItem('cc-appearance', appearance);
  }, [appearance]);
  useEffect(() => {
    function shortcut(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPalette(open => !open);
      }
    }
    window.addEventListener('keydown', shortcut);
    return () => window.removeEventListener('keydown', shortcut);
  }, []);
  const navigation = <nav aria-label="Workspace">
    {(['Workspace', 'Policy', 'Workspace Admin'] as const).map(group => <div className="nav-group" key={group}>
      <p>{group}</p>{allowed.filter(page => page.group === group).map(({ path, label, icon: Icon }) =>
        <NavLink key={path} end to={{ pathname: path, search: range }} onClick={() => setMobile(false)}>
          <Icon size={16} aria-hidden="true" />{label}
        </NavLink>)}
    </div>)}
  </nav>;
  return <div className="app-shell">
    <a className="skip-link" href="#workspace">Skip to content</a>
    <aside className="sidebar"><Link to="/" className="brand-link"><Brand /></Link>
      {navigation}
    </aside>
    <div className="main-frame">
      <header className="topbar">
        <Dialog.Root open={mobile} onOpenChange={setMobile}>
          <Dialog.Trigger asChild><Button className="icon-button mobile-nav" aria-label="Open navigation"><Menu size={18} /></Button></Dialog.Trigger>
          <Dialog.Portal><div className="overlay" aria-hidden="true" /><Dialog.Content className="mobile-menu">
            <Dialog.Title className="sr-only">Workspace Navigation</Dialog.Title><Dialog.Description className="sr-only">Choose a workspace page.</Dialog.Description>
            <Brand /><Dialog.Close className="button icon-button close" aria-label="Close navigation"><X size={18} /></Dialog.Close>{navigation}
          </Dialog.Content></Dialog.Portal>
        </Dialog.Root>
        <Breadcrumb path={location.pathname} params={params} pages={allowed} group={primary?.group ?? 'Workspace'} admin={session.role === 'admin'} />
        <div className="top-actions">
          <Button className="search-trigger" aria-label="Open command palette" onClick={() => setPalette(true)}><Search size={16} aria-hidden="true" /><span>Find anything</span><kbd>⌘ K</kbd></Button>
          <Dropdown.Root modal={false}>
            <Dropdown.Trigger asChild><Button className="range-trigger"><CalendarClock size={16} aria-hidden="true" />{rangeLabel(params)}<ChevronDown size={13} aria-hidden="true" /></Button></Dropdown.Trigger>
            <Dropdown.Portal><Dropdown.Content className="menu" align="end" sideOffset={7}>
              <Dropdown.Label>Time range</Dropdown.Label>
              {periods.map(period => <Dropdown.Item key={period.seconds} onSelect={() => setParams(withPeriod(params, period.seconds, Math.floor(Date.now() / 1000)))}>{period.label}</Dropdown.Item>)}
            </Dropdown.Content></Dropdown.Portal>
          </Dropdown.Root>
          <Dropdown.Root modal={false}>
            <Dropdown.Trigger asChild><Button className="avatar" aria-label={'Account: ' + session.name}>{session.name.slice(0, 2).toUpperCase()}</Button></Dropdown.Trigger>
            <Dropdown.Portal><Dropdown.Content className="menu" align="end" sideOffset={7}>
              <Dropdown.Label><strong>{session.name}</strong><span className="account-role">{session.role === 'admin' ? 'Administrator' : 'Viewer'}</span></Dropdown.Label>
              <Dropdown.Item asChild><Link to="/security"><Shield size={15} aria-hidden="true" />Account Security</Link></Dropdown.Item>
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
      <main id="workspace" className="workspace" tabIndex={-1}>{action.feedback && <Feedback {...action.feedback} />}{children}</main>
    </div>
    <CommandPalette open={palette} onOpenChange={setPalette} pages={allowed} range={range} />
  </div>;
}

function Breadcrumb({ path, params, pages: available, group, admin }: {
  path: string; params: URLSearchParams; pages: readonly typeof pages[number][]; group: typeof pages[number]['group']; admin: boolean;
}) {
  const engine = /^\/fleet\/([^/]+)$/.exec(path)?.[1];
  return engine ? <EngineBreadcrumb engine={engine} path={path} params={params} pages={available} group={group} admin={admin} /> :
    <CrumbMenu path={path} params={params} pages={available} group={group} admin={admin} />;
}

type CrumbProps = Parameters<typeof Breadcrumb>[0];

function EngineBreadcrumb({ engine, ...props }: CrumbProps & { engine: string }) {
  const { query } = useQuery('fleet/' + engine, engineSchema);
  return <CrumbMenu {...props} engineName={query.state === 'ready' ? query.data.name : undefined} />;
}

function CrumbMenu({ path, params, pages: available, group, admin, engineName }: CrumbProps & { engineName?: string }) {
  const crumbs = breadcrumbs(path, params, available, engineName);
  const last = crumbs.at(-1);
  const range = preserveRange(params).toString();
  const siblings: {path: string; label: string}[] = available.filter(page => page.group === group && page.path !== path);
  if (admin && group === 'Policy' && path !== '/blocklists/destinations') siblings.push({ path: '/blocklists/destinations', label: 'Delivery Destinations' });
  return <nav className="breadcrumb" aria-label="Breadcrumb">
    {crumbs.slice(0, -1).map((item, i) => <span className="crumb-parent" key={i}>
      <Link to={{ pathname: item.path, search: range }} title={item.label}>{item.label}</Link><span className="slash" aria-hidden="true">/</span>
    </span>)}
    <Dropdown.Root modal={false}>
      <Dropdown.Trigger asChild><Button className="crumb-current" aria-current="page" title={last?.label}><span>{last?.label}</span><ChevronDown size={13} aria-hidden="true" /></Button></Dropdown.Trigger>
      <Dropdown.Portal><Dropdown.Content className="menu" align="start" sideOffset={7}>
        <Dropdown.Label>{group} pages</Dropdown.Label>
        {siblings.map(item => <Dropdown.Item key={item.path} asChild><Link to={{ pathname: item.path, search: range }}>{item.label}</Link></Dropdown.Item>)}
      </Dropdown.Content></Dropdown.Portal>
    </Dropdown.Root>
  </nav>;
}

function CommandPalette({ open, onOpenChange, pages: items, range }: {
  open: boolean; onOpenChange: (open: boolean) => void; pages: readonly typeof pages[number][]; range: string;
}) {
  const [query, setQuery] = useState(''), [active, setActive] = useState(0);
  const navigate = useNavigate();
  const matches = items.filter(item => item.label.toLowerCase().includes(query.trim().toLowerCase()));
  const selected = matches[active];
  function close(next: boolean) {
    onOpenChange(next);
    if (!next) { setQuery(''); setActive(0); }
  }
  function go(path: string) {
    void navigate({ pathname: path, search: range });
    close(false);
  }
  return <Dialog.Root open={open} onOpenChange={close}>
    <Dialog.Portal><div className="overlay" aria-hidden="true" /><Dialog.Content className="palette">
      <Dialog.Title className="sr-only">Command Palette</Dialog.Title><Dialog.Description className="sr-only">Search for a workspace page.</Dialog.Description>
      <div className="palette-input"><Search size={20} aria-hidden="true" /><input value={query} aria-label="Search pages"
        placeholder="Go to a page…" aria-controls="command-results"
        onChange={event => { setQuery(event.target.value); setActive(0); }}
        onKeyDown={event => {
          if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            event.preventDefault();
            setActive(index => matches.length ? (index + (event.key === 'ArrowDown' ? 1 : matches.length - 1)) % matches.length : 0);
          } else if (event.key === 'Enter' && selected) go(selected.path);
        }} /><kbd>Esc</kbd></div>
      <div id="command-results" className="palette-results">
        {matches.map(({ path, label, icon: Icon }, index) => <button type="button" key={path}
          className={active === index ? 'selected' : ''} onPointerMove={() => setActive(index)} onClick={() => go(path)}>
          <Icon size={16} aria-hidden="true" />{label}<ArrowRight size={14} aria-hidden="true" />
        </button>)}
        {matches.length === 0 && <p className="empty"><CircleHelp size={18} aria-hidden="true" />No matching pages.</p>}
      </div>
    </Dialog.Content></Dialog.Portal>
  </Dialog.Root>;
}
