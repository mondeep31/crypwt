import { Box, Static, Text, useApp, useInput } from 'ink';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { CliError, setIo, type Io } from '../prompt';
import { VERSION } from '../program';
import { describeError } from '../session';
import { initPick, pickHelp, pickKey, pickRows, type PickKey, type PickState } from '../picker';
import {
  complete,
  type CommandInfo,
  type Suggestion,
  type Value,
  type ValueKind,
} from './complete';
import type { Status } from './data';
import type { LineResult } from './run-line';

export interface ShellDeps {
  commands: CommandInfo[];
  runLine: (line: string) => Promise<LineResult>;
  loadValues: (kind: ValueKind, project?: string) => Promise<Value[]>;
  readStatus: () => Promise<Status>;
  /** Leaves the shell; Ink's own exit unless a test supplies one. */
  onExit?: () => void;
}

type ItemKind = 'banner' | 'command' | 'out' | 'info' | 'error';
interface Item {
  id: number;
  kind: ItemKind;
  text: string;
}

interface PromptState {
  question: string;
  hidden: boolean;
  resolve: (value: string) => void;
  reject: (error: Error) => void;
}

interface PickerState {
  title: string;
  state: PickState;
  resolve: (indexes: number[]) => void;
  reject: (error: Error) => void;
}

function Picker({ picker }: { picker: PickerState }) {
  const { rows, total, above, below } = pickRows(picker.state);
  const { multi, filter, chosen } = picker.state;
  return (
    <Box flexDirection="column">
      <Text>
        <Text color="yellow">{picker.title}</Text>
        {filter ? <Text dimColor> filter: </Text> : null}
        {filter}
      </Text>
      {above > 0 && <Text dimColor> ↑ {above} more</Text>}
      {rows.map(({ item, active, chosen: on }, i) => (
        <Text key={i} color={active ? 'cyan' : undefined}>
          {active ? '❯ ' : '  '}
          {multi ? (on ? '◉ ' : '○ ') : ''}
          {item.label}
          {item.hint ? <Text dimColor> {item.hint}</Text> : null}
        </Text>
      ))}
      {total === 0 && <Text dimColor> nothing matches</Text>}
      {below > 0 && <Text dimColor> ↓ {below} more</Text>}
      <Text dimColor>
        {pickHelp(multi)}
        {multi && chosen.size ? ` · ${chosen.size} selected` : ''}
      </Text>
    </Box>
  );
}

const MENU_ROWS = 8;
const SPINNER = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

/** Hints like "run: crypwt login" become "run: /login" inside the shell. */
const forShell = (text: string) => text.replace(/\brun: crypwt /g, 'run: /');

let nextId = 0;
const item = (kind: ItemKind, text: string): Item => ({ id: nextId++, kind, text });

function StatusLine({ status }: { status: Status | null }) {
  if (!status) return null;
  const where = [status.org, status.project].filter(Boolean).join(' / ') || 'no project selected';
  return (
    <Text dimColor>
      {status.loggedIn ? (status.email ?? 'logged in') : 'not logged in'} · {where} ·{' '}
      {status.unlocked ? 'unlocked' : status.sealed ? 'touch id' : 'locked'} · {status.server}
    </Text>
  );
}

function Menu({ suggestions, index }: { suggestions: Suggestion[]; index: number }) {
  const start = Math.min(
    Math.max(0, index - Math.floor(MENU_ROWS / 2)),
    Math.max(0, suggestions.length - MENU_ROWS),
  );
  const visible = suggestions.slice(start, start + MENU_ROWS);
  const width = Math.min(34, Math.max(...visible.map((s) => s.label.length)) + 2);
  return (
    <Box flexDirection="column" paddingLeft={2}>
      {visible.map((s, i) => {
        const selected = start + i === index;
        return (
          <Box key={s.label + s.insert}>
            <Box width={width} flexShrink={0}>
              <Text color={selected ? 'cyan' : undefined} bold={selected} wrap="truncate">
                {s.label}
              </Text>
            </Box>
            <Text dimColor={!selected} wrap="truncate">
              {s.detail}
            </Text>
          </Box>
        );
      })}
      <Text dimColor>
        {suggestions.length > MENU_ROWS ? `${index + 1}/${suggestions.length} · ` : ''}↑↓ select ·
        tab complete · enter run · esc close
      </Text>
    </Box>
  );
}

/** The input line with a block cursor. */
function Line({ value, cursor }: { value: string; cursor: number }) {
  const before = value.slice(0, cursor);
  const at = value[cursor] ?? ' ';
  const after = value.slice(cursor + 1);
  return (
    <Text>
      {before}
      <Text inverse>{at}</Text>
      {after}
    </Text>
  );
}

export function Shell({ commands, runLine, loadValues, readStatus, onExit }: ShellDeps) {
  const app = useApp();
  const exit = onExit ?? app.exit;
  /** Set by a Ctrl+C that cleared text or met a running command; the next one leaves. */
  const [exitArmed, setExitArmed] = useState(false);
  const [items, setItems] = useState<Item[]>(() => [
    item('banner', `crypwt ${VERSION}`),
    item('info', 'Type / to see commands, /help for help, /exit to leave.'),
  ]);
  const [staticKey, setStaticKey] = useState(0);
  const [input, setInput] = useState('');
  const [cursor, setCursor] = useState(0);
  const [history, setHistory] = useState<string[]>([]);
  const [historyIndex, setHistoryIndex] = useState<number | null>(null);
  const [menuIndex, setMenuIndex] = useState(0);
  const [menuClosed, setMenuClosed] = useState(false);
  const [running, setRunning] = useState<string | null>(null);
  const [progressText, setProgressText] = useState<string | null>(null);
  const [prompt, setPrompt] = useState<PromptState | null>(null);
  const [picker, setPicker] = useState<PickerState | null>(null);
  const [answer, setAnswer] = useState('');
  const [status, setStatus] = useState<Status | null>(null);
  const [values, setValues] = useState<Map<string, Value[]>>(() => new Map());
  const loading = useRef(new Set<string>());
  const [frame, setFrame] = useState(0);

  const push = useCallback((kind: ItemKind, text: string) => {
    setItems((list) => [...list, item(kind, text)]);
  }, []);

  const refreshStatus = useCallback(() => {
    readStatus().then(setStatus, () => {});
  }, [readStatus]);
  useEffect(refreshStatus, [refreshStatus]);

  // Commands write and ask through this while the shell is open.
  useEffect(() => {
    const ask = (question: string, hidden: boolean) =>
      new Promise<string>((resolve, reject) => {
        setAnswer('');
        setPrompt({ question, hidden, resolve, reject });
      });
    const io: Io = {
      interactive: () => true,
      out: (text) => push('out', text),
      info: (text) => push('info', forShell(text)),
      value: (text) => push('out', text.replace(/\n$/, '')),
      progress: setProgressText,
      ask: (question) => ask(question, false),
      askHidden: (question) => ask(question, true),
      pick: (title, choices, multi, initial) =>
        new Promise<number[]>((resolve, reject) => {
          setPicker({ title, state: initPick(choices, multi, initial), resolve, reject });
        }),
      readStdin: () =>
        Promise.reject(new CliError('reading standard input is not available in the shell')),
    };
    const previous = setIo(io);
    return () => void setIo(previous);
  }, [push]);

  useEffect(() => {
    if (!running) return;
    const timer = setInterval(() => setFrame((f) => (f + 1) % SPINNER.length), 80);
    return () => clearInterval(timer);
  }, [running]);

  const cacheKey = (kind: ValueKind, project?: string) => `${kind}:${project ?? ''}`;
  const completion = useMemo(
    () => complete(input, commands, (kind, project) => values.get(cacheKey(kind, project))),
    [input, commands, values],
  );

  // Fetch server values the menu asks for, once per command run.
  useEffect(() => {
    const wants = completion.wants;
    if (!wants) return;
    const key = cacheKey(wants.kind, wants.project);
    if (loading.current.has(key)) return;
    loading.current.add(key);
    loadValues(wants.kind, wants.project)
      .catch(() => [] as Value[])
      .then((list) => setValues((map) => new Map(map).set(key, list)));
  }, [completion.wants, loadValues]);

  const suggestions = completion.suggestions;
  const menuOpen = !menuClosed && !prompt && !running && suggestions.length > 0;
  const selected = menuOpen ? suggestions[Math.min(menuIndex, suggestions.length - 1)] : undefined;

  const edit = (value: string, at = value.length) => {
    setInput(value);
    setCursor(at);
    setMenuIndex(0);
    setMenuClosed(false);
  };

  const submit = async (line: string) => {
    const trimmed = line.trim();
    edit('');
    setHistoryIndex(null);
    if (!trimmed) return;
    setHistory((list) => (list.at(-1) === trimmed ? list : [...list, trimmed]));
    push('command', trimmed);
    setRunning(trimmed);
    let result: LineResult = 'done';
    try {
      result = await runLine(trimmed);
    } catch (error) {
      push('error', `error: ${forShell(describeError(error))}`);
    } finally {
      setRunning(null);
      setProgressText(null);
      setPrompt(null);
      setPicker(null);
      // Labels, names and the selection may have changed.
      loading.current.clear();
      setValues(new Map());
      refreshStatus();
    }
    if (result === 'exit') exit();
    if (result === 'clear') {
      process.stdout.write('\u001b[2J\u001b[3J\u001b[H');
      setItems([]);
      setStaticKey((k) => k + 1);
    }
  };

  useInput((char, key) => {
    if (picker) {
      let pk: PickKey | null = null;
      if (key.ctrl && char === 'c') pk = 'escape';
      else if (key.ctrl && char === 'a') pk = 'all';
      else if (key.upArrow) pk = 'up';
      else if (key.downArrow) pk = 'down';
      else if (key.escape) pk = 'escape';
      else if (key.return) pk = 'enter';
      else if (key.backspace || key.delete) pk = 'backspace';
      else if (char === ' ') pk = 'space';
      else if (char && !key.ctrl && !key.meta) pk = { char };
      if (!pk) return;
      const result = pickKey(picker.state, pk);
      if (!result.done) {
        setPicker({ ...picker, state: result.state });
        return;
      }
      setPicker(null);
      if ('cancelled' in result) picker.reject(new CliError('cancelled', 130));
      else {
        push(
          'info',
          `${picker.title} ${result.indexes.map((i) => picker.state.items[i]!.label).join(', ')}`,
        );
        picker.resolve(result.indexes);
      }
      return;
    }
    if (prompt) {
      if (key.ctrl && char === 'c') {
        prompt.reject(new CliError('cancelled', 130));
        setPrompt(null);
      } else if (key.return || /[\r\n]/.test(char)) {
        // Fast typing or a paste delivers the text and the Enter in one chunk.
        const value = (answer + (key.return ? '' : char.split(/[\r\n]/)[0]!)).trim();
        prompt.resolve(value);
        if (!prompt.hidden) push('info', `${prompt.question}${value}`);
        setPrompt(null);
      } else if (key.backspace || key.delete) {
        setAnswer((a) => a.slice(0, -1));
      } else if (char && !key.ctrl && !key.meta) {
        setAnswer((a) => a + char.replace(/[\r\n]/g, ''));
      }
      return;
    }
    // Ctrl+C clears the line first and leaves on the second press; on an empty line, at once.
    const ctrlC = key.ctrl && char === 'c';
    if (!ctrlC && exitArmed) setExitArmed(false);
    if (running) {
      if (ctrlC) {
        if (exitArmed) exit();
        else setExitArmed(true);
      }
      return;
    }

    if (ctrlC) {
      if (exitArmed || !input) return exit();
      edit('');
      setExitArmed(true);
      return;
    }
    if (key.ctrl && char === 'd' && !input) return exit();
    if (!key.return && /[\r\n]/.test(char)) {
      // Text and Enter in one chunk (fast typing, or a pasted line): run what is there.
      const [first] = char.split(/[\r\n]/);
      void submit(input.slice(0, cursor) + first + input.slice(cursor));
      return;
    }
    if (key.return) {
      if (selected && selected.insert !== input && selected.insert.trimEnd() !== input.trimEnd()) {
        edit(selected.insert);
      } else {
        void submit(input);
      }
      return;
    }
    if (key.tab) {
      if (selected) edit(selected.insert);
      return;
    }
    if (key.escape) {
      setMenuClosed(true);
      return;
    }
    if (key.upArrow || key.downArrow) {
      if (menuOpen) {
        const n = suggestions.length;
        setMenuIndex((i) => (key.upArrow ? (i - 1 + n) % n : (i + 1) % n));
        return;
      }
      if (history.length === 0) return;
      const last = history.length - 1;
      const index =
        historyIndex === null
          ? key.upArrow
            ? last
            : null
          : key.upArrow
            ? Math.max(0, historyIndex - 1)
            : historyIndex >= last
              ? null
              : historyIndex + 1;
      setHistoryIndex(index);
      const value = index === null ? '' : history[index]!;
      setInput(value);
      setCursor(value.length);
      setMenuClosed(true);
      return;
    }
    if (key.leftArrow) return setCursor((c) => Math.max(0, c - 1));
    if (key.rightArrow) return setCursor((c) => Math.min(input.length, c + 1));
    if (key.ctrl && char === 'a') return setCursor(0);
    if (key.ctrl && char === 'e') return setCursor(input.length);
    if (key.ctrl && char === 'u') return edit(input.slice(cursor), 0);
    if (key.ctrl && char === 'w') {
      const start = input.slice(0, cursor).replace(/\S+\s*$/, '').length;
      return edit(input.slice(0, start) + input.slice(cursor), start);
    }
    if (key.backspace || key.delete) {
      if (cursor === 0) return;
      return edit(input.slice(0, cursor - 1) + input.slice(cursor), cursor - 1);
    }
    if (char && !key.ctrl && !key.meta) {
      const text = char.replace(/[\r\n]+/g, ' ');
      edit(input.slice(0, cursor) + text + input.slice(cursor), cursor + text.length);
    }
  });

  return (
    <>
      <Static key={staticKey} items={items}>
        {(entry) => {
          switch (entry.kind) {
            case 'banner':
              return (
                <Text key={entry.id} bold>
                  {entry.text}
                </Text>
              );
            case 'command':
              return (
                <Box key={entry.id} marginTop={1}>
                  <Text color="cyan">› </Text>
                  <Text bold>{entry.text}</Text>
                </Box>
              );
            case 'error':
              return (
                <Text key={entry.id} color="red">
                  {entry.text}
                </Text>
              );
            case 'info':
              return (
                <Text key={entry.id} dimColor>
                  {entry.text}
                </Text>
              );
            default:
              return <Text key={entry.id}>{entry.text}</Text>;
          }
        }}
      </Static>

      {running && !prompt && !picker && (
        <Box marginTop={1}>
          <Text color="cyan">{SPINNER[frame]} </Text>
          <Text dimColor>{progressText ?? running}</Text>
        </Box>
      )}

      <Box
        marginTop={1}
        borderStyle="round"
        borderColor={prompt || picker ? 'yellow' : 'gray'}
        paddingX={1}
      >
        {picker ? (
          <Picker picker={picker} />
        ) : prompt ? (
          <Text>
            <Text color="yellow">{prompt.question}</Text>
            {prompt.hidden ? '•'.repeat(answer.length) : answer}
            <Text inverse> </Text>
          </Text>
        ) : (
          <Box>
            <Text color="cyan">› </Text>
            {running ? <Text dimColor>{input}</Text> : <Line value={input} cursor={cursor} />}
          </Box>
        )}
      </Box>

      {menuOpen ? (
        <Menu suggestions={suggestions} index={Math.min(menuIndex, suggestions.length - 1)} />
      ) : (
        <Box paddingLeft={2} flexDirection="column">
          {completion.hint && !prompt && !running && <Text dimColor>{completion.hint}</Text>}
          {exitArmed && !prompt ? (
            <Text color="yellow">press ctrl+c again to exit</Text>
          ) : (
            !input &&
            !prompt &&
            !running && <Text dimColor>/ commands · ↑↓ history · ctrl+c exit</Text>
          )}
          <StatusLine status={status} />
        </Box>
      )}
    </>
  );
}
