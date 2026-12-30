import { useState } from 'react';
import type { ReactNode } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import { Plus, X } from 'lucide-react';
import { Button, Field, fields, useAction } from './ui';
import { isAddress } from './search';

type EditorProps = {
  trigger: string; title: string; hint: string; submit: string; success: string;
  onSave: (values: Record<string, string>, form: FormData) => Promise<void>;
  children: ReactNode; disabled?: boolean; edit?: boolean;
};

export function Editor({ trigger, title, hint, submit, success, onSave, children, disabled, edit }: EditorProps) {
  const [open, setOpen] = useState(false);
  const [error, setError] = useState('');
  const action = useAction();
  return <Dialog.Root open={open} onOpenChange={next => {
    if (!action.pending) { setOpen(next); setError(''); }
  }}>
    <Dialog.Trigger asChild><Button className={edit ? '' : 'primary'} disabled={disabled}>
      {!edit && <Plus size={16} aria-hidden="true" />}{trigger}
    </Button></Dialog.Trigger>
    <Dialog.Portal><Dialog.Overlay className="overlay" />
      <Dialog.Content className="modal editor" onPointerDownOutside={event => event.preventDefault()}>
        <Dialog.Title>{title}</Dialog.Title>
        <Dialog.Description>{hint}</Dialog.Description>
        <form className="form-stack" aria-busy={action.pending} onSubmit={event => {
          event.preventDefault();
          if (action.pending) return;
          const form = new FormData(event.currentTarget);
          const values = fields(event);
          setError('');
          void action.run(async () => {
            await onSave(values, form);
            setOpen(false);
          }, success, setError);
        }}>
          <fieldset className="editor-fields" disabled={action.pending}>{children}</fieldset>
          <div className="editor-footer">
            {error && <div role="alert" className="notice error">{error}</div>}
            <div className="flex justify-end gap-2">
              <Dialog.Close type="button" className="button" disabled={action.pending}>Cancel</Dialog.Close>
              <Button className="primary" disabled={action.pending}>{action.pending ? 'Saving…' : submit}</Button>
            </div>
          </div>
        </form>
        <Dialog.Close className="button icon-button close" aria-label="Close" disabled={action.pending}><X size={16} /></Dialog.Close>
      </Dialog.Content>
    </Dialog.Portal>
  </Dialog.Root>;
}

export function Confirm({ label, subject, hint, onConfirm, disabled, danger }: {
  label: string; subject: string; hint: string; onConfirm: () => void; disabled: boolean; danger?: boolean;
}) {
  return <Dialog.Root>
    <Dialog.Trigger asChild><Button className={danger ? 'danger' : ''} disabled={disabled}>{label}</Button></Dialog.Trigger>
    <Dialog.Portal><Dialog.Overlay className="overlay" />
      <Dialog.Content className="modal" role="alertdialog">
        <Dialog.Title>{label}?</Dialog.Title>
        <Dialog.Description><strong>{subject}</strong> · {hint}</Dialog.Description>
        <div className="flex justify-end gap-2 mt-5">
          <Dialog.Close className="button">Cancel</Dialog.Close>
          <Dialog.Close className="button danger" onClick={onConfirm}>{label}</Dialog.Close>
        </div>
      </Dialog.Content>
    </Dialog.Portal>
  </Dialog.Root>;
}

export function AddressField({ name = 'value', label = 'IP or CIDR', defaultValue, required = true }: {
  name?: string; label?: string; defaultValue?: string; required?: boolean;
}) {
  return <Field label={label} name={name} defaultValue={defaultValue} required={required}
    spellCheck={false} autoCapitalize="none" placeholder="192.0.2.0/24"
    onInput={({ currentTarget: input }) => {
      const value = input.value.trim();
      input.setCustomValidity((!required && !value) || isAddress(value) ? '' : 'Enter an IPv4 or IPv6 address or CIDR range.');
    }} />;
}

export function PolicyFields({ targeted = false }: { targeted?: boolean }) {
  const [duration, setDuration] = useState('24h');
  return <>
    <AddressField />
    <label className="field">Duration<select name={duration === 'custom' ? undefined : 'duration'} value={duration}
      onChange={event => setDuration(event.target.value)}>
      <option value="1h">1 hour</option><option value="6h">6 hours</option><option value="24h">24 hours</option>
      <option value="168h">7 days</option><option value="720h">30 days</option><option value="custom">Custom…</option>
    </select></label>
    {duration === 'custom' && <Field label="Custom duration" hint={`Use hours or minutes, e.g. 1h30m. Maximum ${targeted ? 90 : 365} days.`}
      name="duration" required autoCapitalize="none" spellCheck={false} />}
    <Field label="Reason" name="reason" required maxLength={256} pattern=".*\S.*" placeholder="Why is this address being added?" />
  </>;
}
