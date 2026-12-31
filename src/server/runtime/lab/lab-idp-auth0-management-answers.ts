/**
 * What every call of the lab's Auth0 Management API shares: the request as a call sees it, answers and errors in Auth0's shapes, pages
 * of a list, and reading a body. The calls are in `lab-idp-auth0-management.ts`, which has the table of them, and in
 * `lab-idp-auth0-management-organizations.ts`.
 */
import { z } from 'zod'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'
import type { ExtHttpReply } from './ext-mock-http.ts'
import type { OutgoingMail } from './ext-mock-smtp.ts'
import type { Auth0Directory, Auth0Role, Auth0User } from './lab-idp-auth0-directory.ts'
import type { LabIdpAuth0Config } from './lab-idp-config.ts'

/** Hands a mail of the tenant to the mail catcher of the lab, or of the clone whose app asked. */
export type Auth0MailSender = (mail: OutgoingMail) => void

/** One call whose token is good and has the right. */
export interface Ask {
  readonly provider: LabIdpAuth0Config
  readonly directory: Auth0Directory
  readonly nowMs: number
  readonly sendMail: Auth0MailSender
  /** What stands in the path for its first `{...}`; '' when it has none. */
  readonly id: string
  /** The same for its second one. */
  readonly second: string
  readonly query: URLSearchParams
  readonly body: () => unknown
  /** Refuses the call unless the token has this right too. */
  readonly needs: (right: string) => void
}

const reply = (status: number, body: string): ExtHttpReply => ({
  status,
  headers: [
    ['content-type', 'application/json'],
    ['cache-control', 'no-store'],
  ],
  body,
})
export const ok = (value: unknown, status = 200): ExtHttpReply =>
  reply(status, JSON.stringify(value))
export const done = (): ExtHttpReply => ({
  status: 204,
  headers: [['cache-control', 'no-store']],
  body: '',
})

/** An answer that is an error, in the shape Auth0's libraries read. Its texts hold nothing of the request but names of fields. */
export class Auth0ManagementRefusal extends Error {
  static {
    brandAcrossModuleCopies(this, 'Auth0ManagementRefusal')
  }
  readonly reply: ExtHttpReply
  constructor(status: keyof typeof REASONS, message: string, errorCode: string | null) {
    super(message)
    const code = errorCode === null ? {} : { errorCode }
    this.reply = ok({ statusCode: status, error: REASONS[status], message, ...code }, status)
  }
}
const REASONS = {
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  409: 'Conflict',
}

export const badQuery = (why: string): Auth0ManagementRefusal =>
  new Auth0ManagementRefusal(400, `Query validation error: ${why}`, 'invalid_query_string')
export const badBody = (why: string): Auth0ManagementRefusal =>
  new Auth0ManagementRefusal(400, `Payload validation error: ${why}`, 'invalid_body')

export function userOf(directory: Auth0Directory, id: string): Auth0User {
  const user = directory.user(id)
  if (user === null)
    throw new Auth0ManagementRefusal(404, 'The user does not exist.', 'inexistent_user')
  return user
}

export const shownRole = ({ id, name }: Auth0Role) => ({ id, name, description: '' })

/** The ids of roles that a body names: every one of them exists, or the call does nothing. */
export function existingRoles(ask: Ask): readonly string[] {
  const { roles } = read(someRoles, ask)
  if (!roles.every(id => ask.directory.roles.some(role => role.id === id))) throw noRole()
  return roles
}
export const noRole = (): Auth0ManagementRefusal =>
  new Auth0ManagementRefusal(404, 'The role does not exist.', null)

/** `value` of the query parameter `key` as a whole number; `usual` when it is not there. */
function whole(query: URLSearchParams, key: string, usual: number): number {
  const sent = query.get(key)
  if (sent === null) return usual
  const value = Number(sent)
  // One number has one spelling: no sign, no blank, no `1e2`.
  if (!Number.isSafeInteger(value) || value < 0 || String(value) !== sent)
    throw badQuery(`${key} must be a whole number`)
  return value
}

/** `value` of the query parameter `key` as true or false; `usual` when it is not there. */
export function yesOrNo(query: URLSearchParams, key: string, usual: boolean): boolean {
  const sent = query.get(key) ?? String(usual)
  if (sent !== 'true' && sent !== 'false') throw badQuery(`${key} must be true or false`)
  return sent === 'true'
}

export const PAGE = ['page', 'per_page', 'include_totals']
/** Lists that Auth0 also gives from a place on (`from`, `take`): its libraries ask for organizations and members so. */
export const FROM = [...PAGE, 'from', 'take']
/** Auth0's own default and maximum of `per_page` and `take`. */
const PER_PAGE = { usual: 50, most: 100 }

/** The lists that take 0 rows a page, by the key that holds them. */
const TAKES_NO_ROWS = ['users', 'authenticators']

/** How many rows a page has. */
function pageSize(query: URLSearchParams, key: 'per_page' | 'take', least: 0 | 1): number {
  const size = whole(query, key, PER_PAGE.usual)
  if (size < least || size > PER_PAGE.most)
    throw badQuery(`${key} must be ${least} to ${PER_PAGE.most}`)
  return size
}

/** One page of a list; the key `name` holds it when the app asks for the totals too. */
export function paged(
  query: URLSearchParams,
  name: string,
  rows: readonly unknown[],
): ExtHttpReply {
  const limit = pageSize(query, 'per_page', TAKES_NO_ROWS.includes(name) ? 0 : 1)
  const start = whole(query, 'page', 0) * limit
  const shown = rows.slice(start, start + limit)
  if (!yesOrNo(query, 'include_totals', false)) return ok(shown)
  // Auth0 says the length of the page only for users, and never how many invitations there are.
  const length = name === 'users' ? { length: shown.length } : {}
  const total = name === 'invitations' ? {} : { total: rows.length }
  return ok({ start, limit, ...length, ...total, [name]: shown })
}

/**
 * {@link paged}, or with `take` or `from` the rows from a place on. `next` is the id of the first row that is left, so an app may take
 * away what it has read before it goes on.
 */
export function pagedFrom<Row>(
  query: URLSearchParams,
  name: string,
  rows: readonly Row[],
  { idOf, show }: { idOf: (row: Row) => string; show: (row: Row) => unknown },
): ExtHttpReply {
  const from = query.get('from')
  if (from === null && !query.has('take')) return paged(query, name, rows.map(show))
  if (query.has('page') || query.has('per_page'))
    throw badQuery('from and take do not go with page and per_page')
  // The answer has a name for its rows either way, so this changes nothing; Auth0's library sends it beside `take`.
  yesOrNo(query, 'include_totals', true)
  const take = pageSize(query, 'take', 1)
  const start = from === null ? 0 : rows.findIndex(row => idOf(row) === from)
  if (start < 0) throw badQuery('from must be the `next` of an answer before')
  const rest = rows[start + take]
  const next = rest === undefined ? {} : { next: idOf(rest) }
  return ok({ [name]: rows.slice(start, start + take).map(show), ...next })
}

const someRoles = z.strictObject({ roles: z.array(z.string().min(1)).min(1) })

export function read<T>(schema: z.ZodType<T>, { body }: Ask): T {
  const read = schema.safeParse(body())
  if (read.success) return read.data
  const why = read.error.issues.map(({ path, message }) => [...path, message].join(': '))
  throw badBody(why.join('; '))
}

export const noted = (at: number): string => new Date(at).toISOString()

/** Metadata is merged at its first level: null takes one entry away. */
export function merged<T>(
  old: Readonly<Record<string, T>>,
  change: Readonly<Record<string, T | null>>,
): Record<string, T> {
  const all = Object.entries<T | null>({ ...old, ...change })
  return Object.fromEntries(all.filter((entry): entry is [string, T] => entry[1] !== null))
}
