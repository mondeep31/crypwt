import type { Command, Option } from 'commander';
import { quote, tokenize } from './tokenize';

export interface ArgInfo {
  name: string;
  required: boolean;
}

export interface OptionInfo {
  /** `--field` or, for short-only options, `-f`. */
  flag: string;
  flags: string;
  description: string;
  takesValue: boolean;
  names: string[];
}

export interface CommandInfo {
  path: string[];
  /** Names and aliases for each path segment. */
  names: string[][];
  description: string;
  args: ArgInfo[];
  options: OptionInfo[];
  /** Has an action of its own (some groups, like `org`, only hold subcommands). */
  runnable: boolean;
  hasSubcommands: boolean;
}

function optionInfo(option: Option): OptionInfo {
  return {
    flag: option.long ?? option.short ?? option.flags,
    flags: option.flags,
    description: option.description,
    takesValue: option.required || option.optional,
    names: [option.long, option.short].filter((n): n is string => Boolean(n)),
  };
}

/** Every command in the tree, depth first, as plain data. */
export function commandTree(program: Command): CommandInfo[] {
  const list: CommandInfo[] = [];
  const walk = (command: Command, path: string[], names: string[][]) => {
    for (const sub of command.commands) {
      const subPath = [...path, sub.name()];
      const subNames = [...names, [sub.name(), ...sub.aliases()]];
      list.push({
        path: subPath,
        names: subNames,
        description: sub.description(),
        args: sub.registeredArguments.map((a) => ({ name: a.name(), required: a.required })),
        options: sub.options.map(optionInfo),
        runnable: Boolean((sub as unknown as { _actionHandler?: unknown })._actionHandler),
        hasSubcommands: sub.commands.length > 0,
      });
      walk(sub, subPath, subNames);
    }
  };
  walk(program, [], []);
  return list;
}

export const GLOBAL_OPTIONS: OptionInfo[] = [
  {
    flag: '--project',
    flags: '-p, --project <name>',
    description: 'act on this project instead of the selected one',
    takesValue: true,
    names: ['--project', '-p'],
  },
  {
    flag: '--help',
    flags: '-h, --help',
    description: 'show help for the command',
    takesValue: false,
    names: ['--help', '-h'],
  },
];

/** Values the shell can fetch from the server to complete an argument. */
export type ValueKind = 'secret' | 'project' | 'org' | 'webhook';

export interface Value {
  value: string;
  detail?: string;
}

export interface Suggestion {
  /** What the menu shows on the left. */
  label: string;
  detail: string;
  /** The whole input line after choosing it. */
  insert: string;
}

export interface Completion {
  suggestions: Suggestion[];
  /** Usage of the command being typed, when there is nothing to suggest. */
  hint?: string;
  /** A kind of value that would help but has not been loaded yet. */
  wants?: { kind: ValueKind; project?: string };
}

/** Which server values fit a positional argument, by command and argument name. */
export function valueKindFor(path: string[], arg: string): ValueKind | undefined {
  const top = path[0];
  if (arg === 'label' && (top === 'secret' || top === 'ssh' || top === 'totp')) return 'secret';
  if (top === 'project' && arg === 'name' && ['use', 'delete'].includes(path[1]!)) return 'project';
  if (top === 'org' && path.length === 2 && arg === 'name' && ['use', 'delete'].includes(path[1]!))
    return 'org';
  if (top === 'org' && path[1] === 'webhook' && arg === 'id') return 'webhook';
  return undefined;
}

export function usage(command: CommandInfo): string {
  const args = command.args.map((a) => (a.required ? `<${a.name}>` : `[${a.name}]`));
  const options = command.options.length > 0 ? ['[options]'] : [];
  return ['/' + command.path.join(' '), ...args, ...options].join(' ');
}

const startsWith = (value: string, prefix: string) =>
  value.toLowerCase().startsWith(prefix.toLowerCase());

/**
 * What to offer for the line typed so far. Only lines that start with `/` get suggestions.
 * `values` returns loaded server values, or undefined when they are not loaded yet.
 */
export function complete(
  input: string,
  commands: CommandInfo[],
  values: (kind: ValueKind, project?: string) => Value[] | undefined,
): Completion {
  if (!input.startsWith('/')) return { suggestions: [] };
  const body = input.slice(1);
  const words = tokenize(body);
  const trailing = body === '' || /\s$/.test(body);
  const done = trailing ? words : words.slice(0, -1);
  const partial = trailing ? '' : (words.at(-1) ?? '');
  // The completed words, re-quoted, with the partial word removed: the base of every insert.
  const base = '/' + done.map(quote).join(' ') + (done.length > 0 ? ' ' : '');

  // The deepest command the completed words name.
  let matched: CommandInfo | undefined;
  let depth = 0;
  for (; depth < done.length; depth++) {
    const next = commands.find(
      (c) =>
        c.path.length === depth + 1 &&
        c.names.slice(0, depth).every((names, i) => names.includes(done[i]!)) &&
        (matched === undefined || c.path.slice(0, depth).join(' ') === matched.path.join(' ')) &&
        c.names[depth]!.includes(done[depth]!),
    );
    if (!next) break;
    matched = next;
  }

  // Still choosing a command.
  if (depth === done.length && (!matched || matched.hasSubcommands)) {
    const prefix = matched ? matched.path : [];
    const below = commands.filter(
      (c) =>
        c.path.length > prefix.length &&
        prefix.every((segment, i) => c.path[i] === segment) &&
        (c.runnable || !c.hasSubcommands),
    );
    const rest = (c: CommandInfo) => c.path.slice(prefix.length).join(' ');
    const direct = below.filter((c) => startsWith(rest(c), partial));
    // From the top, `/get` also finds `secret get`.
    const loose =
      prefix.length === 0 && partial !== ''
        ? below.filter(
            (c) => !direct.includes(c) && c.path.some((segment) => startsWith(segment, partial)),
          )
        : [];
    const suggestions = [...direct, ...loose].map((c) => ({
      label: '/' + c.path.join(' '),
      detail: c.description,
      insert: '/' + c.path.join(' ') + ' ',
    }));
    if (matched?.runnable && partial === '') {
      suggestions.unshift({
        label: '/' + matched.path.join(' '),
        detail: matched.description,
        insert: input,
      });
    }
    return { suggestions };
  }
  // An unknown command, or an unknown subcommand of a group that runs nothing itself.
  if (!matched || (matched.hasSubcommands && !matched.runnable)) return { suggestions: [] };

  // Typing arguments and options of `matched`.
  const command = matched;
  const options = [...command.options, ...GLOBAL_OPTIONS];
  const after = done.slice(depth);
  let positional = 0;
  let project: string | undefined;
  let valueOf: OptionInfo | undefined;
  for (let i = 0; i < after.length; i++) {
    const word = after[i]!;
    const option = options.find((o) => o.names.includes(word.split('=')[0]!));
    if (option) {
      if (option.takesValue && !word.includes('=')) {
        if (i + 1 < after.length) {
          if (option.flag === '--project') project = after[i + 1];
          i++;
        } else valueOf = option;
      }
      continue;
    }
    if (!word.startsWith('-')) positional++;
  }

  if (partial.startsWith('-') && !valueOf) {
    return {
      suggestions: options
        .filter((o) => o.names.some((n) => startsWith(n, partial)))
        .map((o) => ({ label: o.flags, detail: o.description, insert: base + o.flag + ' ' })),
    };
  }

  const kind: ValueKind | undefined = valueOf
    ? valueOf.flag === '--project'
      ? 'project'
      : undefined
    : command.args[positional]
      ? valueKindFor(command.path, command.args[positional]!.name)
      : undefined;
  const hint = usage(command);
  if (!kind) return { suggestions: [], hint };
  const loaded = values(kind, project);
  if (!loaded) return { suggestions: [], hint, wants: { kind, ...(project ? { project } : {}) } };
  return {
    suggestions: loaded
      .filter((v) => startsWith(v.value, partial))
      .map((v) => ({
        label: v.value,
        detail: v.detail ?? '',
        insert: base + quote(v.value) + ' ',
      })),
    hint,
  };
}
