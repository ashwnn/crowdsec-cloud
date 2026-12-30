import { createContext, useCallback, useContext, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import * as Toast from '@radix-ui/react-toast';
import { AlertCircle, CircleCheck, X } from 'lucide-react';
import { useLocation } from 'react-router-dom';

type Notice = { message: string; error?: boolean; reset?: boolean };
const Notifications = createContext<((notice: Notice) => void) | null>(null);

export function useNotify() {
  const notify = useContext(Notifications);
  if (!notify) throw new Error('Missing ToastProvider');
  return notify;
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();
  const [page, setPage] = useState(pathname);
  const nextID = useRef(0);
  const [notices, setNotices] = useState<(Notice & { id: number })[]>([]);
  if (page !== pathname) {
    setPage(pathname);
    setNotices([]);
  }
  const notify = useCallback((notice: Notice) => {
    const item = { ...notice, id: nextID.current++ };
    setNotices(previous => item.reset ? [item] : [...previous.filter(n => n.message !== item.message).slice(-2), item]);
  }, []);
  return <Notifications.Provider value={notify}>
    {children}
    <Toast.Provider>
      {notices.map(({ id, message, error }) => {
        const Icon = error ? AlertCircle : CircleCheck;
        return <Toast.Root key={id} className="toast" data-error={!!error}
          duration={error ? 9000 : 5000} type={error ? 'foreground' : 'background'}>
          <Icon size={18} aria-hidden="true" />
          <Toast.Description>{message}</Toast.Description>
          <Toast.Close aria-label="Dismiss notification"><X size={16} aria-hidden="true" /></Toast.Close>
        </Toast.Root>;
      })}
      <Toast.Viewport className="toast-viewport" />
    </Toast.Provider>
  </Notifications.Provider>;
}
