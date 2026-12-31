/**
 * The part of Auth0's Management API that the lab's tenant has: users, their roles and their rights, under
 * `https://<domain>/api/v2/`. {@link CALLS} is the whole of it. Pure functions over the tenant's {@link Auth0Directory}; `lab-idp.ts`
 * checks the token's signature and serves the answers.
 *
 * Rights, statuses, fields and error texts are those of Auth0's own description of the API
 * (https://auth0.com/docs/api/management/v2, read on 2026-12-30). A filter, field or value that the lab does not know is refused and
 * never ignored: an ignored filter would show the app too many users.
 */
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import type { ExtHttpReply, ExtHttpRequest } from './ext-mock-http.ts'
import { hasScope } from './ext-oidc-tokens.ts'
import type { OidcServerGrant, OidcVerifiedToken } from './ext-oidc-tokens.ts'
import {
  AUTH0_USER_STORE,
  auth0Identity,
  auth0ProfileOf,
  auth0UserId,
} from './lab-idp-auth0-directory.ts'
import type { Auth0Directory, Auth0Role, Auth0User } from './lab-idp-auth0-directory.ts'
import type { LabIdpAuth0Config } from './lab-idp-config.ts'

export const AUTH0_MANAGEMENT_PATH = '/api/v2/'
/** Whom a token for the Management API is for. */
const managementAudience = ({ domain }: LabIdpAuth0Config): string =>
  `https://${domain}${AUTH0_MANAGEMENT_PATH}`

// kovo-cap: physical:AUTH0_SERVER_TOKEN_LIFETIME (Auth0's own default, an OAuth 2.0 token wire field)
const AUTH0_SERVER_TOKEN_LIFETIME_SEC = 86_400

/**
 * A token for the app's server itself (`grant_type=client_credentials`): for an API of the tenant, or for the Management API with the
 * rights `management` of the client. The lab file does not say which rights a client has at an API of the app, so it gets all of them.
 */
export function auth0ServerGrant(
  provider: LabIdpAuth0Config,
  clientId: string,
  form: URLSearchParams,
): OidcServerGrant {
  const refused = (status: number, error: string, description: string): OidcServerGrant => {
    return { kind: 'refused', status, error, description }
  }
  const client = provider.clients.find(c => c.clientId === clientId)
  if (client === undefined || client.clientSecret === null)
    return refused(403, 'unauthorized_client', 'client_credentials is not for a public client')
  if (form.has('organization'))
    return refused(400, 'invalid_request', "the lab's Auth0 has no server token of an organization")
  const audience = form.get('audience') || provider.defaultAudience
  if (audience === null) return refused(400, 'invalid_request', 'audience is missing')
  const api = provider.apis.find(a => a.audience === audience)
  const isManagement = audience === managementAudience(provider)
  if (!isManagement && api === undefined)
    return refused(
      403,
      'access_denied',
      'the audience is no API of signIn.auth0.apis in .kovo/lab.json',
    )
  const rights = isManagement ? client.management : api?.permissions
  if (rights === undefined)
    return refused(
      403,
      'unauthorized_client',
      'this client has no `management` in signIn.auth0.clients of .kovo/lab.json',
    )
  const asked = form.get('scope')
  const given = asked ? rights.filter(right => hasScope(asked, right)) : rights
  const scope = given.join(' ')
  return {
    kind: 'issues',
    sub: `${clientId}${SERVER_SUBJECT}`,
    scope,
    lifetimeSec: AUTH0_SERVER_TOKEN_LIFETIME_SEC,
    claims: {
      aud: audience,
      azp: clientId,
      scope,
      gty: SERVER_GRANT,
      ...(api?.rbac === true ? { permissions: given } : {}),
    },
  }
}
const SERVER_SUBJECT = '@clients'
const SERVER_GRANT = 'client-credentials'

/** The tenant that a call is for. */
export interface Auth0Tenant {
  readonly provider: LabIdpAuth0Config
  /** Null while no client of the tenant has `management`: then nobody can have a good token either. */
  readonly directory: Auth0Directory | null
  readonly nowMs: number
}

/** One call whose token is good and has the right. */
interface Ask {
  readonly provider: LabIdpAuth0Config
  readonly directory: Auth0Directory
  readonly nowMs: number
  /** What stands in the path for `{id}`; '' when it has none. */
  readonly id: string
  readonly query: URLSearchParams
  readonly body: () => unknown
}

const reply = (status: number, body: string): ExtHttpReply => ({
  status,
  headers: [
    ['content-type', 'application/json'],
    ['cache-control', 'no-store'],
  ],
  body,
})
const ok = (value: unknown, status = 200): ExtHttpReply => reply(status, JSON.stringify(value))
const done = (): ExtHttpReply => ({
  status: 204,
  headers: [['cache-control', 'no-store']],
  body: '',
})

/** An answer that is an error, in the shape Auth0's libraries read. Its texts hold nothing of the request but names of fields. */
class Refusal extends Error {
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

const badQuery = (why: string): Refusal =>
  new Refusal(400, `Query validation error: ${why}`, 'invalid_query_string')
const badBody = (why: string): Refusal =>
  new Refusal(400, `Payload validation error: ${why}`, 'invalid_body')

function userOf({ directory, id }: Ask): Auth0User {
  const user = directory.user(id)
  if (user === null) throw new Refusal(404, 'The user does not exist.', 'inexistent_user')
  return user
}

function shownUser(user: Auth0User): Record<string, unknown> {
  const { password: _never, roles: _ownCall, groups: _notAuth0s, ...shown } = user
  const { provider, id } = auth0Identity(user.user_id)
  const isOwn = provider === 'auth0'
  const identity = { connection: isOwn ? AUTH0_USER_STORE : provider, provider, user_id: id }
  const isEmpty = (value: unknown): boolean =>
    value === null || (typeof value === 'object' && Object.keys(value).length === 0)
  return {
    ...Object.fromEntries(Object.entries(shown).filter(([, value]) => !isEmpty(value))),
    // Of another provider the lab cannot tell whether it is a social one.
    identities: [isOwn ? { ...identity, isSocial: false } : identity],
  }
}
const shownRole = ({ id, name }: Auth0Role) => ({ id, name, description: '' })

const PAGE = ['page', 'per_page', 'include_totals']
/** Auth0's own default and maximum of `per_page`. */
const PER_PAGE = { usual: 50, most: 100 }

/** One page of a list; the key `name` holds it when the app asks for the totals too. */
function paged(query: URLSearchParams, name: string, rows: readonly unknown[]): ExtHttpReply {
  const whole = (key: string, usual: number): number => {
    const sent = query.get(key)
    if (sent === null) return usual
    const value = Number(sent)
    // One number has one spelling: no sign, no blank, no `1e2`.
    if (!Number.isSafeInteger(value) || value < 0 || String(value) !== sent)
      throw badQuery(`${key} must be a whole number`)
    return value
  }
  const page = whole('page', 0)
  const limit = whole('per_page', PER_PAGE.usual)
  if (limit > PER_PAGE.most) throw badQuery(`per_page must be ${PER_PAGE.most} or less`)
  const totals = query.get('include_totals') ?? 'false'
  if (totals !== 'true' && totals !== 'false')
    throw badQuery('include_totals must be true or false')
  const start = page * limit
  const shown = rows.slice(start, start + limit)
  if (totals === 'false') return ok(shown)
  // Auth0 says the length of the page only for users.
  const length = name === 'users' ? { length: shown.length } : {}
  return ok({ start, limit, ...length, total: rows.length, [name]: shown })
}

function listUsers({ directory, query }: Ask): ExtHttpReply {
  const q = query.get('q')
  if (q === null) return paged(query, 'users', directory.users.map(shownUser))
  const [open, close] = ['email:"', '"']
  // What stands between the quotes has to be one address, so no other term, wildcard or operator of the query language gets through.
  const address = z.email().safeParse(q.slice(open.length, -close.length))
  if (!q.startsWith(open) || !q.endsWith(close) || !address.success)
    throw badQuery('the lab takes only email:"<the whole address>" as q')
  const found = directory.byEmail(address.data)
  return paged(query, 'users', found === null ? [] : [shownUser(found)])
}

function usersByEmail({ directory, query }: Ask): ExtHttpReply {
  const email = query.get('email')
  if (!email) throw badQuery('email is missing')
  // Case counts here, as Auth0's description says.
  return ok(directory.users.filter(user => user.email === email).map(shownUser))
}

const name = z.string().min(1)
const metadata = z.record(z.string(), z.json())
/** What both a new user and a change may say. Sending a mail is not in the lab, so it cannot be asked for. */
const both = {
  blocked: z.boolean().optional(),
  email_verified: z.boolean().optional(),
  user_metadata: metadata.optional(),
  app_metadata: metadata.optional(),
  verify_email: z.literal(false).optional(),
}
const newUser = z.strictObject({
  ...both,
  connection: z.literal(AUTH0_USER_STORE),
  email: z.email(),
  password: name,
  /** Without the provider, which Auth0 puts before it. */
  user_id: name
    .refine(id => [...id].every(c => c.trim() !== '' && c !== '|'), 'no blank and no "|"')
    .optional(),
  name: name.optional(),
  nickname: name.optional(),
  picture: z.url().optional(),
  given_name: name.optional(),
  family_name: name.optional(),
})
/** Null takes a value away; an address and a password a user of the store always has. */
const changedUser = z.strictObject({
  ...both,
  connection: z.literal(AUTH0_USER_STORE).optional(),
  email: z.email().optional(),
  password: name.optional(),
  name: name.nullable().optional(),
  nickname: name.nullable().optional(),
  picture: z.url().nullable().optional(),
  given_name: name.nullable().optional(),
  family_name: name.nullable().optional(),
})
const someRoles = z.strictObject({ roles: z.array(name).min(1) })

function read<T>(schema: z.ZodType<T>, { body }: Ask): T {
  const read = schema.safeParse(body())
  if (read.success) return read.data
  const why = read.error.issues.map(({ path, message }) => [...path, message].join(': '))
  throw badBody(why.join('; '))
}

const noted = (at: number): string => new Date(at).toISOString()

function createUser(ask: Ask): ExtHttpReply {
  const { directory, nowMs } = ask
  const asked = read(newUser, ask)
  const email = asked.email.toLowerCase()
  const id = asked.user_id === undefined ? directory.newId() : `auth0|${asked.user_id}`
  if (directory.byEmail(email) !== null || directory.isUsed(id))
    throw new Refusal(409, 'The user already exists.', 'auth0_idp_error')
  const made = auth0ProfileOf(email)
  const user: Auth0User = {
    user_id: id,
    email,
    email_verified: asked.email_verified ?? false,
    password: asked.password,
    blocked: asked.blocked ?? false,
    name: asked.name ?? email,
    nickname: asked.nickname ?? made.nickname,
    picture: asked.picture ?? made.picture,
    given_name: asked.given_name ?? null,
    family_name: asked.family_name ?? null,
    user_metadata: asked.user_metadata ?? {},
    app_metadata: asked.app_metadata ?? {},
    roles: [],
    groups: [],
    created_at: noted(nowMs),
    updated_at: noted(nowMs),
  }
  directory.put(user)
  return ok(shownUser(user), 201)
}

/** Metadata is merged at its first level: null takes one entry away, and an empty object all of them. */
function merged(old: Auth0User['app_metadata'], change: Auth0User['app_metadata'] | undefined) {
  if (change === undefined) return old
  if (Object.keys(change).length === 0) return {}
  const all = Object.entries({ ...old, ...change })
  return Object.fromEntries(all.filter(([, value]) => value !== null))
}

function changeUser(ask: Ask): ExtHttpReply {
  const { directory, nowMs } = ask
  const old = userOf(ask)
  const change = read(changedUser, ask)
  if (Object.keys(change).length === 0) throw badBody('there is nothing to change')
  const { verify_email: _false, connection: _theOnly, ...values } = change
  const ofTheStore = [values.email, values.email_verified, values.password]
  if (auth0Identity(old.user_id).provider !== 'auth0' && ofTheStore.some(v => v !== undefined))
    throw new Refusal(
      400,
      "The user's main connection does not support this operation.",
      'operation_not_supported',
    )
  const email = values.email?.toLowerCase() ?? old.email
  const holder = directory.byEmail(email)
  if (holder !== null && holder.user_id !== old.user_id)
    throw new Refusal(400, 'The specified new email already exists.', 'auth0_idp_error')
  const said = Object.fromEntries(Object.entries(values).filter(([, v]) => v !== undefined))
  const user: Auth0User = {
    ...old,
    // Nobody has confirmed a new address yet, and a new password ends the block of an administrator (Auth0's "Block and unblock users").
    email_verified: email === old.email && old.email_verified,
    blocked: values.password === undefined && old.blocked,
    ...said,
    email,
    user_metadata: merged(old.user_metadata, values.user_metadata),
    app_metadata: merged(old.app_metadata, values.app_metadata),
    updated_at: noted(nowMs),
  }
  directory.put(user)
  return ok(shownUser(user))
}

/** Auth0's description has no 404 here: a user that is not there is as good as deleted. */
function deleteUser({ directory, id }: Ask): ExtHttpReply {
  directory.remove(id)
  return done()
}

/** All of the roles named, or none when one of them does not exist. */
function changeRoles(ask: Ask, next: (has: string[], named: string[]) => string[]): ExtHttpReply {
  const { directory } = ask
  const user = userOf(ask)
  const { roles } = read(someRoles, ask)
  if (!roles.every(id => directory.roles.some(role => role.id === id))) throw noRole()
  directory.put({ ...user, roles: next(user.roles, roles) })
  return done()
}
const noRole = (): Refusal => new Refusal(404, 'The role does not exist.', null)

function oneRole({ directory, id }: Ask): ExtHttpReply {
  const role = directory.roles.find(r => r.id === id)
  if (role === undefined) throw noRole()
  return ok(shownRole(role))
}

/** The rights the lab file gives the account. It gives none to a role, so every one is the user's own. */
function userPermissions(ask: Ask): ExtHttpReply {
  const { provider, query } = ask
  const { user_id } = userOf(ask)
  const own = provider.accounts.find(a => auth0UserId(provider, a.email) === user_id)
  const rows = provider.apis.flatMap(({ audience, permissions }) =>
    permissions
      .filter(right => own?.permissions.includes(right))
      .map(right => ({
        permission_name: right,
        description: '',
        resource_server_name: audience,
        resource_server_identifier: audience,
        sources: [{ source_id: '', source_name: '', source_type: 'DIRECT' }],
      })),
  )
  return paged(query, 'permissions', rows)
}

/** The right a call needs: one of several, or every one. */
type Right = { readonly kind: 'any' | 'all'; readonly of: readonly string[] }
const any = (...of: string[]): Right => ({ kind: 'any', of })
const all = (...of: string[]): Right => ({ kind: 'all', of })

interface Call {
  readonly method: string
  /** Under {@link AUTH0_MANAGEMENT_PATH}. */
  readonly path: string
  readonly right: Right
  /** The query parameters it takes; any other is refused. */
  readonly takes: readonly string[]
  readonly run: (ask: Ask) => ExtHttpReply
}

const call = (
  method: string,
  path: string,
  right: Right,
  run: Call['run'],
  takes: readonly string[] = [],
): Call => ({ method, path, right, takes, run })

/** Every call the lab has. Rights that only a user's own token or another provider's tokens need are not here. */
const CALLS: readonly Call[] = [
  call('GET', 'users', any('read:users'), listUsers, [...PAGE, 'q']),
  call('POST', 'users', any('create:users'), createUser),
  call('GET', 'users/{id}', any('read:users'), ask => ok(shownUser(userOf(ask)))),
  call('PATCH', 'users/{id}', any('update:users'), changeUser),
  call('DELETE', 'users/{id}', any('delete:users'), deleteUser),
  call('GET', 'users-by-email', any('read:users'), usersByEmail, ['email']),
  call(
    'GET',
    'users/{id}/roles',
    all('read:users', 'read:roles', 'read:role_members'),
    ask => paged(ask.query, 'roles', ask.directory.rolesOf(userOf(ask)).map(shownRole)),
    PAGE,
  ),
  call('POST', 'users/{id}/roles', any('update:users', 'create:role_members'), ask =>
    changeRoles(ask, (has, named) => [...new Set([...has, ...named])]),
  ),
  call('DELETE', 'users/{id}/roles', any('update:users', 'delete:role_members'), ask =>
    changeRoles(ask, (has, named) => has.filter(id => !named.includes(id))),
  ),
  call(
    'GET',
    'roles',
    any('read:roles'),
    ({ directory, query }) => paged(query, 'roles', directory.roles.map(shownRole)),
    PAGE,
  ),
  call('GET', 'roles/{id}', any('read:roles'), oneRole),
  call('GET', 'users/{id}/permissions', any('read:users'), userPermissions, PAGE),
]

/** The call a request is for, with what stands for `{id}`; null when the lab has none. */
function callOf(method: string, path: string): { call: Call; id: string } | null {
  const parts = path.slice(AUTH0_MANAGEMENT_PATH.length).split('/')
  for (const row of CALLS) {
    const wanted = row.path.split('/')
    const fits = wanted.every((part, i) => part === parts[i] || (part === '{id}' && !!parts[i]))
    if (row.method !== method || wanted.length !== parts.length || !fits) continue
    const at = wanted.indexOf('{id}')
    try {
      return { call: row, id: at < 0 ? '' : decodeURIComponent(parts[at] ?? '') }
    } catch {
      // A `%` that starts no character: no user or role has such an id.
      return null
    }
  }
  return null
}

/** Whether the token was given to a server of this tenant for exactly this API. No user's own token is. */
function isServerToken(
  provider: LabIdpAuth0Config,
  { kind, clientId, payload }: OidcVerifiedToken,
): boolean {
  return (
    kind === 'access_token' &&
    payload['aud'] === managementAudience(provider) &&
    payload['gty'] === SERVER_GRANT &&
    payload.sub === `${clientId}${SERVER_SUBJECT}`
  )
}

function checkRight({ kind, of }: Right, scope: string): void {
  const has = (right: string): boolean => hasScope(scope, right)
  const refused = (words: string): Refusal =>
    new Refusal(
      403,
      `Insufficient scope, expected ${words} of: ${of.join(', ')}`,
      'insufficient_scope',
    )
  switch (kind) {
    case 'any':
      if (!of.some(has)) throw refused('any')
      return
    case 'all':
      if (!of.every(has)) throw refused('all')
      return
    default:
      assertNever(kind, 'Auth0 right')
  }
}

function readJson({ headers, body }: ExtHttpRequest): unknown {
  const type = headers.find(([key]) => key.toLowerCase() === 'content-type')?.[1] ?? ''
  if (type.split(';')[0]?.trim().toLowerCase() !== 'application/json')
    throw badBody('the body must be application/json')
  try {
    return JSON.parse(body.toString('utf8'))
  } catch {
    throw badBody('the body is not valid JSON')
  }
}

/**
 * Answers one request under {@link AUTH0_MANAGEMENT_PATH}. `token`: the request's bearer token when this tenant signed it and it is
 * live, else null.
 */
export function auth0Management(
  { provider, directory, nowMs }: Auth0Tenant,
  req: ExtHttpRequest,
  { pathname, searchParams: query }: URL,
  token: OidcVerifiedToken | null,
): ExtHttpReply {
  try {
    const asked = callOf(req.method, pathname)
    if (asked === null) throw new Refusal(404, "The lab's Auth0 does not have this call.", null)
    if (directory === null || token === null || !isServerToken(provider, token))
      throw new Refusal(401, 'Invalid token.', null)
    const { right, takes, run } = asked.call
    checkRight(right, String(token.payload['scope']))
    const names = [...query.keys()]
    if (new Set(names).size !== names.length) throw badQuery('a parameter is there twice')
    if (!names.every(key => takes.includes(key)))
      throw badQuery(`the lab takes ${takes.length === 0 ? 'none' : takes.join(', ')} here`)
    return run({ provider, directory, nowMs, id: asked.id, query, body: () => readJson(req) })
  } catch (err) {
    if (err instanceof Refusal) return err.reply
    throw err
  }
}
