const KEY = /^[A-Za-z_][A-Za-z0-9_.-]*$/;

/** Parses the common .env dialect: comments, `export`, single, double and unquoted values. */
export function parseDotenv(text: string): Record<string, string> {
  return parse(text, (message) => {
    throw new Error(message);
  });
}

/**
 * Parses pasted or uploaded text as forgivingly as it can: lines that are not `KEY=value`
 * are skipped and reported instead of failing the whole paste. Several .env files pasted
 * one after another work too; a key that repeats keeps its last value.
 */
export function parseDotenvLoose(text: string): {
  values: Record<string, string>;
  skipped: number[];
} {
  const skipped: number[] = [];
  const values = parse(text.replace(/^\uFEFF/, ''), (_message, line) => skipped.push(line));
  return { values, skipped };
}

/** Whether text looks like .env content (at least one `KEY=value` line), for paste handling. */
export function looksLikeDotenv(text: string): boolean {
  return text
    .replace(/\r\n?/g, '\n')
    .split('\n')
    .some((line) => /^\s*(export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*=/.test(line));
}

function parse(
  text: string,
  invalid: (message: string, line: number) => void,
): Record<string, string> {
  const out: Record<string, string> = {};
  const lines = text.replace(/\r\n?/g, '\n').split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq < 0) {
      invalid(`line ${i + 1}: expected KEY=value`, i + 1);
      continue;
    }
    const key = line
      .slice(0, eq)
      .replace(/^export\s+/, '')
      .trim();
    if (!KEY.test(key)) {
      invalid(`line ${i + 1}: invalid key`, i + 1);
      continue;
    }
    let value = line.slice(eq + 1).trim();
    const quote = value[0];
    if (quote === '"' || quote === "'") {
      // Quoted values may span lines.
      let body = value.slice(1);
      const start = i;
      while (!hasClosingQuote(body, quote)) {
        if (++i >= lines.length) break;
        body += `\n${lines[i]}`;
      }
      if (!hasClosingQuote(body, quote)) {
        invalid(`unterminated quote for ${key}`, start + 1);
        // Read on from the line after the key, so a stray quote costs one line only.
        i = start;
        continue;
      }
      body = body.slice(0, closingQuoteIndex(body, quote));
      value =
        quote === '"'
          ? body.replace(
              /\\([nrt"\\$])/g,
              (_, c: string) => ({ n: '\n', r: '\r', t: '\t' })[c] ?? c,
            )
          : body;
    } else {
      const comment = value.search(/\s#/);
      if (comment >= 0) value = value.slice(0, comment).trim();
    }
    out[key] = value;
  }
  return out;
}

function closingQuoteIndex(body: string, quote: string): number {
  for (let i = 0; i < body.length; i++) {
    if (body[i] === '\\' && quote === '"') i++;
    else if (body[i] === quote) return i;
  }
  return -1;
}

function hasClosingQuote(body: string, quote: string): boolean {
  return closingQuoteIndex(body, quote) >= 0;
}

export function formatDotenv(values: Record<string, string>): string {
  return (
    Object.entries(values)
      .map(([key, value]) => {
        if (/^[A-Za-z0-9_@%+=:,./-]*$/.test(value)) return `${key}=${value}`;
        const escaped = value
          .replace(/\\/g, '\\\\')
          .replace(/"/g, '\\"')
          .replace(/\$/g, '\\$')
          .replace(/\n/g, '\\n')
          .replace(/\r/g, '\\r');
        return `${key}="${escaped}"`;
      })
      .join('\n') + '\n'
  );
}

export function isEnvKey(key: string): boolean {
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(key);
}
