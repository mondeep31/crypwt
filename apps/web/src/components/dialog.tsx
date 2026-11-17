'use client';

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react';
import { XIcon } from './icons';
import { Button, Input } from './ui';

/** A modal built on the native <dialog>: focus trap, Escape and backdrop come for free. */
export function Modal({
  open,
  onClose,
  title,
  description,
  children,
  width = 'max-w-md',
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: ReactNode;
  children: ReactNode;
  width?: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  // Several modals are mounted at once (sidebar, drawer, confirm), so ids must be unique.
  const titleId = useId();
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    if (!open && dialog.open) dialog.close();
  }, [open]);

  return (
    <dialog
      ref={ref}
      onClose={onClose}
      onClick={(event) => {
        // A click on the backdrop lands on the dialog element itself.
        if (event.target === ref.current) onClose();
      }}
      aria-labelledby={titleId}
      className={`m-auto w-[calc(100%-2rem)] ${width} rounded-xl border border-line-strong bg-surface p-0 text-fg shadow-2xl`}
    >
      {open && (
        <div className="p-5">
          <div className="mb-4 flex items-start justify-between gap-4">
            <div>
              <h2 id={titleId} className="text-[15px] font-semibold">
                {title}
              </h2>
              {description && <div className="mt-1 text-[13px] text-muted">{description}</div>}
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close"
              className="rounded p-1 text-muted hover:bg-raised hover:text-fg"
            >
              <XIcon />
            </button>
          </div>
          {children}
        </div>
      )}
    </dialog>
  );
}

export interface ConfirmOptions {
  title: string;
  body?: ReactNode;
  confirmLabel?: string;
  danger?: boolean;
  /** The person must type this exact text before confirming. */
  typeToConfirm?: string;
}

type Confirm = (options: ConfirmOptions) => Promise<boolean>;

const ConfirmContext = createContext<Confirm | null>(null);

export function useConfirm(): Confirm {
  const confirm = useContext(ConfirmContext);
  if (!confirm) throw new Error('ConfirmProvider is missing');
  return confirm;
}

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [request, setRequest] = useState<ConfirmOptions & { resolve: (ok: boolean) => void }>();
  const [typed, setTyped] = useState('');

  const confirm = useCallback<Confirm>(
    (options) =>
      new Promise<boolean>((resolve) => {
        setTyped('');
        setRequest({ ...options, resolve });
      }),
    [],
  );

  const finish = (ok: boolean) => {
    request?.resolve(ok);
    setRequest(undefined);
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    finish(true);
  };
  const blocked = request?.typeToConfirm !== undefined && typed !== request.typeToConfirm;

  return (
    <ConfirmContext.Provider value={confirm}>
      {children}
      <Modal open={!!request} onClose={() => finish(false)} title={request?.title ?? ''}>
        <form onSubmit={submit} className="space-y-4">
          {request?.body && <div className="text-[13px] text-muted">{request.body}</div>}
          {request?.typeToConfirm !== undefined && (
            <label className="block space-y-1.5">
              <span className="text-[12px] text-muted">
                Type <span className="font-mono text-fg">{request.typeToConfirm}</span> to confirm
              </span>
              <Input
                autoFocus
                autoComplete="off"
                value={typed}
                onChange={(e) => setTyped(e.target.value)}
              />
            </label>
          )}
          <div className="flex justify-end gap-2">
            <Button type="button" onClick={() => finish(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant={request?.danger ? 'danger' : 'primary'}
              disabled={blocked}
              autoFocus={request?.typeToConfirm === undefined}
            >
              {request?.confirmLabel ?? 'Confirm'}
            </Button>
          </div>
        </form>
      </Modal>
    </ConfirmContext.Provider>
  );
}
