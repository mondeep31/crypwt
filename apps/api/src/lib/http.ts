import type { Context } from 'hono';
import type { ContentfulStatusCode } from 'hono/utils/http-status';
import type { z } from 'zod';

export class HttpError extends Error {
  constructor(
    readonly status: ContentfulStatusCode,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'HttpError';
  }
}

export const badRequest = (message: string, code = 'bad_request') =>
  new HttpError(400, code, message);
export const unauthorized = (message = 'authentication required', code = 'unauthorized') =>
  new HttpError(401, code, message);
export const forbidden = (message = 'not permitted', code = 'forbidden') =>
  new HttpError(403, code, message);
/** Also returned when the caller lacks access, so resource existence is not disclosed. */
export const notFound = (message = 'not found') => new HttpError(404, 'not_found', message);
export const conflict = (message: string, code = 'conflict') => new HttpError(409, code, message);

export async function parseBody<S extends z.ZodType>(c: Context, schema: S): Promise<z.output<S>> {
  let raw: unknown;
  try {
    raw = await c.req.json();
  } catch {
    throw badRequest('request body must be JSON');
  }
  const result = schema.safeParse(raw);
  if (!result.success) {
    const issue = result.error.issues[0];
    const where = issue?.path.length ? `${issue.path.join('.')}: ` : '';
    throw badRequest(`${where}${issue?.message ?? 'invalid request'}`, 'validation_error');
  }
  return result.data;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Path ids are validated before they reach a uuid column; a malformed one is simply not found. */
export function idParam(c: Context, name: string): string {
  const value = c.req.param(name);
  if (!value || !UUID.test(value)) throw notFound();
  return value.toLowerCase();
}
