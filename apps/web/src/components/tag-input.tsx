'use client';

import { MAX_TAGS, normalizeTags } from '@crypwt/shared';
import { useMemo, useState, type KeyboardEvent } from 'react';
import { XIcon } from './icons';
import { cx } from './ui';

/** A small tag chip, as shown on secret rows and in the editor. */
export function TagChip({
  tag,
  active,
  onRemove,
}: {
  tag: string;
  active?: boolean;
  onRemove?: () => void;
}) {
  return (
    <span
      className={cx(
        'inline-flex max-w-40 shrink-0 items-center gap-1 rounded-full border px-2 py-px text-[11px] font-medium leading-4',
        active ? 'border-accent text-accent' : 'border-line-strong bg-raised text-muted',
      )}
    >
      <span className="truncate">{tag}</span>
      {onRemove && (
        <button
          type="button"
          aria-label={`Remove tag ${tag}`}
          className="text-faint hover:text-fg"
          onClick={onRemove}
        >
          <XIcon width={11} height={11} />
        </button>
      )}
    </span>
  );
}

/**
 * Chips typed in one at a time: Enter or a comma adds the tag, x removes it. `draft` is
 * lifted so a tag typed but not yet confirmed is still saved with the form.
 */
export function TagInput({
  tags,
  onChange,
  draft,
  onDraftChange,
  suggestions = [],
}: {
  tags: string[];
  onChange: (tags: string[]) => void;
  draft: string;
  onDraftChange: (draft: string) => void;
  suggestions?: string[];
}) {
  const [focused, setFocused] = useState(false);
  const full = tags.length >= MAX_TAGS;

  function add(raw: string) {
    onChange(normalizeTags([...tags, ...raw.split(',')]).slice(0, MAX_TAGS));
    onDraftChange('');
  }

  function onKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === 'Enter' || event.key === ',') {
      event.preventDefault();
      if (draft.trim()) add(draft);
    } else if (event.key === 'Backspace' && !draft && tags.length > 0) {
      onChange(tags.slice(0, -1));
    }
  }

  const matching = useMemo(() => {
    const have = new Set(tags.map((t) => t.toLowerCase()));
    const needle = draft.trim().toLowerCase();
    return suggestions
      .filter((s) => !have.has(s.toLowerCase()) && s.toLowerCase().includes(needle))
      .slice(0, 8);
  }, [suggestions, tags, draft]);

  return (
    <div>
      <div className="flex min-h-9 flex-wrap items-center gap-1.5 rounded-md border border-line-strong bg-bg px-2 py-1 focus-within:border-accent">
        {tags.map((tag) => (
          <TagChip key={tag} tag={tag} onRemove={() => onChange(tags.filter((t) => t !== tag))} />
        ))}
        <input
          aria-label="Add a tag"
          className="h-7 min-w-24 flex-1 bg-transparent text-fg placeholder:text-faint focus:outline-none"
          placeholder={
            full ? `${MAX_TAGS} tags at most` : tags.length ? '' : 'Type and press Enter'
          }
          disabled={full}
          maxLength={40}
          value={draft}
          onChange={(e) => onDraftChange(e.target.value)}
          onKeyDown={onKeyDown}
          onFocus={() => setFocused(true)}
          onBlur={() => setFocused(false)}
        />
      </div>
      {focused && matching.length > 0 && !full && (
        <div className="mt-1.5 flex flex-wrap gap-1.5">
          {matching.map((tag) => (
            <button
              key={tag}
              type="button"
              // Keeps focus in the input, so the list does not close before the click lands.
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => add(tag)}
              className="rounded-full border border-dashed border-line-strong px-2 py-px text-[11px] text-muted hover:border-accent hover:text-fg"
            >
              + {tag}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
