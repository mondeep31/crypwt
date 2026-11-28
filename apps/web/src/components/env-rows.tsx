'use client';

import { looksLikeDotenv, parseDotenvLoose } from '@crypwt/shared';
import { useRef, useState, type ClipboardEvent } from 'react';
import { PlusIcon, XIcon } from './icons';
import { Button, Textarea } from './ui';

export interface EnvRow {
  key: string;
  value: string;
}

export const emptyRow = (): EnvRow => ({ key: '', value: '' });

/** Rows for a stored env secret, with one blank row ready to type into. */
export function rowsFromFields(fields: Record<string, string>): EnvRow[] {
  const rows = Object.entries(fields).map(([key, value]) => ({ key, value }));
  return rows.length ? rows : [emptyRow()];
}

/** Turns the rows into fields; refuses repeated names rather than silently dropping one. */
export function fieldsFromRows(rows: EnvRow[]): Record<string, string> {
  const filled = rows.filter((row) => row.key.trim());
  if (filled.length === 0) throw new Error('Add at least one variable.');
  const names = filled.map((row) => row.key.trim());
  const duplicate = names.find((name, index) => names.indexOf(name) !== index);
  if (duplicate) throw new Error(`The variable "${duplicate}" appears twice.`);
  const bad = names.find((name) => !/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(name));
  if (bad) throw new Error(`"${bad}" is not a valid variable name.`);
  return Object.fromEntries(filled.map((row) => [row.key.trim(), row.value]));
}

/**
 * Merges pasted variables into the rows: existing names get the new value, new names are
 * added, blank rows are dropped. Returns how many were added and updated.
 */
export function mergePasted(rows: EnvRow[], pasted: Record<string, string>) {
  const next = rows.filter((row) => row.key.trim() || row.value);
  let added = 0;
  let updated = 0;
  for (const [key, value] of Object.entries(pasted)) {
    const at = next.findIndex((row) => row.key.trim() === key);
    if (at >= 0) {
      if (next[at]!.value !== value) updated++;
      next[at] = { key, value };
    } else {
      next.push({ key, value });
      added++;
    }
  }
  return { rows: next.length ? next : [emptyRow()], added, updated };
}

/**
 * One row per variable, with a clear way to add more. Pasting .env text anywhere in the
 * list, even several files at once, fills in every variable it finds.
 */
export function EnvRowsEditor({
  rows,
  onChange,
}: {
  rows: EnvRow[];
  onChange: (rows: EnvRow[]) => void;
}) {
  const [notice, setNotice] = useState('');
  const [bulk, setBulk] = useState<string | null>(null);
  const list = useRef<HTMLDivElement>(null);

  const focusLastKey = () =>
    requestAnimationFrame(() =>
      list.current?.querySelector<HTMLInputElement>('[data-row]:last-of-type input')?.focus(),
    );

  function applyText(text: string) {
    const { values, skipped } = parseDotenvLoose(text);
    const count = Object.keys(values).length;
    if (count === 0) {
      setNotice('No KEY=value lines found in what was pasted.');
      return false;
    }
    const merged = mergePasted(rows, values);
    onChange(merged.rows);
    const parts = [
      merged.added && `added ${merged.added}`,
      merged.updated && `updated ${merged.updated}`,
      skipped.length && `skipped line${skipped.length === 1 ? '' : 's'} ${skipped.join(', ')}`,
    ].filter(Boolean);
    setNotice(
      `Pasted ${count} variable${count === 1 ? '' : 's'}${parts.length ? `: ${parts.join(', ')}` : ''}.`,
    );
    return true;
  }

  // A paste of one plain value goes into the field as usual; anything with KEY=value is spread
  // over rows, so a whole .env (or several) can be pasted into any box.
  function onPaste(event: ClipboardEvent<HTMLInputElement>) {
    const text = event.clipboardData.getData('text');
    if (!looksLikeDotenv(text)) return;
    // A single `a=b` pasted as a value (URLs with query strings, say) stays a value.
    if (!text.includes('\n') && event.currentTarget.dataset.part === 'value') return;
    event.preventDefault();
    applyText(text);
  }

  const update = (index: number, patch: Partial<EnvRow>) =>
    onChange(rows.map((row, i) => (i === index ? { ...row, ...patch } : row)));
  const count = rows.filter((row) => row.key.trim()).length;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <span className="text-[13px] font-semibold">
          Variables{' '}
          <span className="font-normal text-muted">
            {count} {count === 1 ? 'variable' : 'variables'}
          </span>
        </span>
        <span className="text-[12px] text-faint">
          Tip: paste a whole .env file into any box to fill every row
        </span>
      </div>

      <div ref={list} className="space-y-2">
        <div className="hidden gap-2 px-1 text-[11px] font-medium uppercase tracking-wide text-faint sm:grid sm:grid-cols-[minmax(0,2fr)_minmax(0,3fr)_40px]">
          <span>Key</span>
          <span>Value</span>
          <span />
        </div>
        {rows.map((row, index) => (
          <div
            key={index}
            data-row
            className="grid grid-cols-[minmax(0,1fr)_40px] gap-2 rounded-lg border border-line bg-bg p-2 sm:grid-cols-[minmax(0,2fr)_minmax(0,3fr)_40px] sm:border-0 sm:bg-transparent sm:p-0"
          >
            <input
              aria-label={`Variable ${index + 1} name`}
              placeholder="KEY_NAME"
              autoComplete="off"
              spellCheck={false}
              data-part="key"
              className="h-11 w-full rounded-md border border-line-strong bg-bg px-3 font-mono text-[14px] text-fg placeholder:text-faint hover:border-faint focus:border-accent focus:outline-none"
              value={row.key}
              onPaste={onPaste}
              onChange={(e) => update(index, { key: e.target.value })}
            />
            <button
              type="button"
              aria-label={`Remove variable ${index + 1}`}
              title="Remove"
              className="row-span-2 flex h-11 w-10 items-center justify-center self-start rounded-md text-muted hover:bg-hover hover:text-danger sm:order-last sm:row-span-1"
              onClick={() => {
                const next = rows.filter((_, i) => i !== index);
                onChange(next.length ? next : [emptyRow()]);
              }}
            >
              <XIcon width={16} height={16} />
            </button>
            <input
              aria-label={`Variable ${index + 1} value`}
              placeholder="value"
              autoComplete="off"
              spellCheck={false}
              data-part="value"
              className="h-11 w-full rounded-md border border-line-strong bg-bg px-3 font-mono text-[14px] text-fg placeholder:text-faint hover:border-faint focus:border-accent focus:outline-none"
              value={row.value}
              onPaste={onPaste}
              onChange={(e) => update(index, { value: e.target.value })}
              onKeyDown={(e) => {
                // Enter on the last value starts the next variable instead of submitting.
                if (e.key === 'Enter' && index === rows.length - 1) {
                  e.preventDefault();
                  onChange([...rows, emptyRow()]);
                  focusLastKey();
                }
              }}
            />
          </div>
        ))}
      </div>

      <div className="grid gap-2 sm:grid-cols-2">
        <button
          type="button"
          onClick={() => {
            onChange([...rows, emptyRow()]);
            focusLastKey();
          }}
          className="flex h-12 items-center justify-center gap-2 rounded-lg border-2 border-dashed border-line-strong text-[14px] font-semibold text-fg transition-colors hover:border-accent hover:text-accent"
        >
          <PlusIcon width={16} height={16} />
          Add variable
        </button>
        <button
          type="button"
          onClick={() => setBulk(bulk === null ? '' : null)}
          className="flex h-12 items-center justify-center gap-2 rounded-lg border-2 border-dashed border-line-strong text-[14px] font-semibold text-muted transition-colors hover:border-accent hover:text-accent"
        >
          Paste .env files
        </button>
      </div>

      {bulk !== null && (
        <div className="space-y-2 rounded-lg border border-line bg-bg p-3">
          <Textarea
            autoFocus
            rows={8}
            className="font-mono text-[13px]"
            placeholder={'# paste one or more .env files\nDATABASE_URL=postgres://...\nAPI_KEY=...'}
            value={bulk}
            onChange={(e) => setBulk(e.target.value)}
          />
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => setBulk(null)}>
              Cancel
            </Button>
            <Button
              type="button"
              variant="primary"
              disabled={!bulk.trim()}
              onClick={() => {
                if (applyText(bulk)) setBulk(null);
              }}
            >
              Add these variables
            </Button>
          </div>
        </div>
      )}

      {notice && (
        <p role="status" className="text-[12px] text-muted">
          {notice}
        </p>
      )}
    </div>
  );
}
