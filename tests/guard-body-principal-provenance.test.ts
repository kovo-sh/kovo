/**
 * Guard-body identity is principal provenance, not "any request read" and not a name list: a guard's member read counts only
 * when the repo's own auth code attaches that request member from a credential verification (`req.auth = verify(token)` in
 * middleware, a guard or a callback handed to the verifier) AND fails closed on that credential (a deny exit under a condition
 * reading it, or a catch around the verifier). A call that cannot deny (a header parser) verifies nothing, and an attach made
 * inside library code (a registered passport strategy) is invisible: fail closed. A guard checking only client-authored metadata (headers, method, url, cookies, a
 * header accessor) is never `proven_enforced` / `admin`, so `nestGuardShape` does not treat `@UseGuards(XGuard)` as a
 * restriction and the route's missing-authz lead survives. The same `.role` read with no attaching auth code fails closed.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  classifyGuardBody,
  collectGuardBodyVerdicts,
  collectGuardPrincipals,
  collectVacuousGuardNames,
  type GuardBodyEvidence,
  MAX_VACUOUS_GUARD_FILES,
} from '../src/server/discovery/audit/guard-body-liveness.ts'
import { nestGuardShape } from '../src/server/discovery/audit/policy-callee-guards.ts'

const show = (e: GuardBodyEvidence | undefined): string =>
  e ? `${e.verdict}${e.admin ? '+admin' : ''}${e.tenant ? '+tenant' : ''}` : 'absent'
const guardFile = (body: string, head = ''): string =>
  `${head}@Injectable()\nexport class XGuard implements CanActivate {\n  canActivate(context: ExecutionContext): boolean {\n${body}\n  }\n}\n`
const REQ = 'const req = context.switchToHttp().getRequest()\n'
const GQL_HEAD = "import { GqlExecutionContext } from '@nestjs/graphql'\n"
const GQL_REQ = 'const { req } = GqlExecutionContext.create(context).getContext()\n'
/** The repo's GraphQL context factory handing the request a next-style handler receives on under `key`. */
const contextFactory = (key: string): string =>
  `export const gql = (req, res, next) =>\n  createHandler({ schema, context: () => (${key === 'req' ? '{ req }' : `{ ${key}: req }`}) })` +
  '(req, res, next)\n'
/** The repo's own auth middleware: verifies the bearer token, denies on a failed verification, attaches the decoded principal
 * at `req.auth`. */
const AUTH_MIDDLEWARE = `import { verify } from 'jsonwebtoken'
export function authenticate(req, res, next) {
  const claims = verify(req.headers.authorization, KEY)
  if (!claims) return res.status(401).end()
  req.auth = claims
  next()
}
`
const verdict = (files: readonly string[]): GuardBodyEvidence | undefined =>
  collectVacuousGuardNames(files.map(text => ({ text }))).verdicts.get('XGuard')
const restricts = (files: readonly string[]): boolean =>
  nestGuardShape('XGuard', collectVacuousGuardNames(files.map(text => ({ text })))).restricts

const METADATA_ONLY: readonly string[] = [
  `${REQ}if (req.headers['x-requested-with'] !== 'XMLHttpRequest') throw new ForbiddenException()\nreturn true`,
  `${REQ}if (req.method !== 'POST') throw new ForbiddenException()\nreturn true`,
  `${REQ}if (!['GET', 'HEAD'].includes(req.method)) throw new ForbiddenException()\nreturn true`,
  `${REQ}if (req.get('x-requested-with') !== 'XMLHttpRequest') throw new ForbiddenException()\nreturn true`,
  `${REQ}const xrw = req.headers['x-requested-with']\nif (xrw !== 'XMLHttpRequest') throw new ForbiddenException()\nreturn true`,
  `const { headers: h } = context.switchToHttp().getRequest()\nif (h.origin !== 'https://a.test') throw new ForbiddenException()\nreturn true`,
  `const { method: m } = context.switchToHttp().getRequest()\nif (m !== 'POST') throw new ForbiddenException()\nreturn true`,
  `${REQ}return req.url.startsWith('/internal') === false`,
  `${REQ}if (req.cookies.csrf !== req.headers['x-csrf']) throw new ForbiddenException()\nreturn true`,
  `const { ...r } = context.switchToHttp().getRequest()\nif (r.method !== 'POST') throw new ForbiddenException()\nreturn true`,
  // A header the guard decodes itself is still client-authored: no repo auth code attaches it.
  `${REQ}const claims = JSON.parse(req.headers['x-claims'])\nif (claims.role !== 'admin') throw new ForbiddenException()\nreturn true`,
]

test('metadata-only guards (x-requested-with, method, url, cookies) are never proven, even beside real auth middleware', () => {
  for (const body of METADATA_ONLY) {
    const ev = verdict([AUTH_MIDDLEWARE, guardFile(body)])
    assert.equal(ev?.verdict, 'unknown', `${show(ev)}: ${body}`)
    assert.equal(ev?.admin, false, body)
    assert.equal(restricts([AUTH_MIDDLEWARE, guardFile(body)]), false, body)
  }
})

test('a role read is proven only when repo auth code attaches that member from a credential verification', () => {
  const roleGuard = guardFile(
    `${REQ}if (req.auth.role !== 'admin') throw new ForbiddenException()\nreturn true`,
  )
  assert.equal(show(verdict([AUTH_MIDDLEWARE, roleGuard])), 'proven_enforced+admin')
  assert.equal(restricts([AUTH_MIDDLEWARE, roleGuard]), true)
  // Same `.role` read, no attaching auth code: fail closed.
  assert.equal(show(verdict([roleGuard])), 'unknown')
  assert.equal(restricts([roleGuard]), false)
  // A metadata check beside the principal check does not hide it; destructured / bound principals are principal reads.
  for (const body of [
    `${REQ}if (req.method !== 'GET' && req.auth.role !== 'admin') throw new ForbiddenException()\nreturn true`,
    `const { auth } = context.switchToHttp().getRequest()\nif (!auth.roles.includes(Role.ADMIN)) throw new ForbiddenException()\nreturn true`,
    `${REQ}const auth = req.auth\nif (auth.get('role') !== 'admin') throw new ForbiddenException()\nreturn true`,
    `${REQ}if (req.auth.is('admin') === false) throw new ForbiddenException()\nreturn true`,
  ])
    assert.equal(show(verdict([AUTH_MIDDLEWARE, guardFile(body)])), 'proven_enforced+admin', body)
  // A member the repo attaches from anything but a credential call proves nothing: a client header parsed by an ambient
  // global, a caller-selected record (selector plane), or a request-independent value.
  for (const attach of [
    "req.auth = JSON.parse(req.headers['x-user'])",
    'req.auth = db.users.find(req.params.id)',
    'req.auth = makeId()',
    "req.auth = { role: 'admin' }",
  ]) {
    const mw = `import { db, makeId } from './db'\nexport function attach(req, res, next) {\n  ${attach}\n  next()\n}\n`
    assert.equal(show(verdict([mw, roleGuard])), 'unknown', attach)
  }
  // A declared callee over a header or cookie that never denies is a parser, not a credential verification; a deny on
  // unrelated request metadata does not make it one. The same call with a deny on its result or a catch around it does.
  for (const body of [
    "const lang = req.headers['accept-language']\n  req.auth = resolveLocale(lang)",
    'req.auth = this.prefs.parse(req.cookies.prefs)',
    "if (req.method === 'TRACE') return res.status(403).end()\n  req.auth = resolveLocale(req.headers['accept-language'])",
  ]) {
    const mw = `import { resolveLocale } from './i18n'\nexport function attach(req, res, next) {\n  ${body}\n  next()\n}\n`
    assert.equal(show(verdict([mw, roleGuard])), 'unknown', body)
  }
  for (const body of [
    'const token = req.headers.authorization\n  const claims = verify(token, KEY)\n  if (!claims) return res.status(401).end()\n  req.auth = claims',
    'try {\n    req.auth = verify(req.headers.authorization, KEY)\n  } catch {\n    return next(new Error())\n  }',
  ]) {
    const mw = `import { verify } from 'jsonwebtoken'\nexport function attach(req, res, next) {\n  ${body}\n  next()\n}\n`
    assert.equal(show(verdict([mw, roleGuard])), 'proven_enforced+admin', body)
  }
  // A parser attaching a selector plane never makes it principal (`req.body = parse(req)`, then `const { role } = req.body`).
  const bodyGuard = guardFile(
    `${REQ}const { role } = req.body\nif (role !== 'admin') throw new ForbiddenException()\nreturn true`,
  )
  const parser =
    "import { parse } from './p'\nexport function m(req, res, next) {\n  req.body = parse(req)\n  next()\n}\n"
  assert.equal(show(verdict([parser, bodyGuard])), 'unknown')
  // Callback-style verification and a guard that verifies and attaches itself are credential data flow too.
  const callback = `const jwt = require('jsonwebtoken')\nmodule.exports = (req, res, next) => {\n  jwt.verify(req.cookies.t, KEY, (err, decoded) => {\n    if (err) return next(err)\n    req.auth = decoded\n    next()\n  })\n}\n`
  assert.equal(show(verdict([callback, roleGuard])), 'proven_enforced+admin')
  const selfVerify = guardFile(
    `const request = context.switchToHttp().getRequest()\nconst claims = await this.jwt.verifyAsync(this.extractToken(request))\n` +
      `if (!claims) return false\nrequest['auth'] = claims\nif (request.auth.role !== 'admin') throw new ForbiddenException()\nreturn true`,
  )
  assert.equal(show(verdict([selfVerify])), 'proven_enforced+admin')
})

const attachMiddleware = (body: string): string =>
  `import { verify, resolve, audit, lookup } from './auth'\nexport function attach(req, res, next) {\n  ${body}\n  next()\n}\n`
const attached = (body: string): string[] => [
  ...collectGuardPrincipals([attachMiddleware(body)]).paths,
]

test('fail-closed is tied to the verification V the attach reads, in the function making that call', () => {
  // Negative clean twin (R6): an unrelated deny (a method check) beside a header parser registers no principal.
  const locale =
    "if (req.method === 'DELETE') return res.status(403).end()\n  req.locale = resolve(req.headers['accept-language'])"
  assert.deepEqual(attached(locale), [])
  const localeGuard = guardFile(
    `${REQ}if (req.locale.role !== 'admin') throw new ForbiddenException()\nreturn true`,
  )
  assert.equal(show(verdict([attachMiddleware(locale), localeGuard])), 'unknown')
  for (const body of [
    // A deny on the verifier's input (absent token) says nothing about V itself.
    'const token = req.headers.authorization\n  if (!token) return res.status(401).end()\n  req.auth = verify(token, KEY)',
    // A try / catch around another call does not cover V's call.
    "try {\n    audit(req.headers['x-trace'])\n  } catch {\n    return res.status(403).end()\n  }\n" +
      '  req.auth = verify(req.headers.authorization, KEY)',
    // A deny in an enclosing function (on another verification) does not cover a call made in a nested function.
    'const claims = verify(req.headers.authorization, KEY)\n  if (!claims) return res.status(401).end()\n' +
      "  const bind = () => {\n    req.auth = lookup(req.headers['x-user'])\n  }\n  bind()",
    // A branch testing V that does not deny (a log) is no fail-closed exit.
    "const claims = verify(req.headers.authorization, KEY)\n  if (!claims) console.warn('no claims')\n  req.auth = claims",
    // A deny before V's call cannot test V.
    'if (!req.auth) return res.status(401).end()\n  req.auth = verify(req.headers.authorization, KEY)',
  ])
    assert.deepEqual(attached(body), [], body)
  for (const body of [
    'const claims = verify(req.headers.authorization, KEY)\n  if (!claims) return res.status(401).end()\n  req.auth = claims',
    'try {\n    req.auth = verify(req.headers.authorization, KEY)\n  } catch (e) {\n    return next(e)\n  }',
    'const { sub } = verify(req.headers.authorization, KEY)\n' +
      '  if (sub === undefined) {\n    throw new UnauthorizedException()\n  }\n  req.auth = sub',
    'verify(req.cookies.t, KEY, (err, decoded) => {\n    if (err || !decoded) return next(err)\n    req.auth = decoded\n  })',
  ])
    assert.deepEqual(attached(body), ['["auth"]'], body)
})

test('an attach helper counts only at a call site handing it the request and a credential-verified value', () => {
  const helper =
    'export class MiddlewareService {\n  bindData(data: AuthContext, request: Request) {\n' +
    '    request.user = data.user\n    request.workspace = data.workspace\n  }\n}\n'
  const caller = (value: string): string =>
    'export class AuthMiddleware {\n  async use(req: Request, res: Response, next: () => void) {\n' +
    `    const data = ${value}\n    if (!data) throw new UnauthorizedException()\n    this.middlewareService.bindData(data, req)\n    next()\n  }\n}\n`
  const wsGuard = guardFile(
    `${REQ}if (req.workspace.role !== 'admin') throw new ForbiddenException()\nreturn true`,
  )
  assert.equal(
    show(verdict([helper, caller('await this.tokens.validate(req)'), wsGuard])),
    'proven_enforced+admin',
  )
  assert.equal(show(verdict([helper, wsGuard])), 'unknown', 'no caller hands the helper a request')
  assert.equal(
    show(verdict([helper, caller('req.body'), wsGuard])),
    'unknown',
    'the value is client-authored',
  )
})

test('a framework registration alone never proves a principal: library-internal attaches are invisible', () => {
  const userGuard = guardFile(
    `${REQ}if (req.user.role !== 'admin') throw new ForbiddenException()\nreturn true`,
  )
  const registered =
    "import { AuthGuard } from '@nestjs/passport'\nexport class JwtGuard extends AuthGuard('jwt') {}\n"
  const strategy =
    "import passport from 'passport'\nimport { Strategy } from 'passport-jwt'\npassport.use(new Strategy(opts, verifyUser))\n"
  for (const files of [[registered, userGuard], [strategy, userGuard], [userGuard]])
    assert.equal(show(verdict(files)), 'unknown')
})

/** Auth code attaching the verified principal on the request read off the GraphQL context. */
const GQL_AUTH = `${GQL_HEAD}import { verify } from 'jsonwebtoken'
export class GqlAuth implements CanActivate {
  canActivate(context: ExecutionContext): boolean {
    ${GQL_REQ}const claims = verify(req.headers.authorization, KEY)
    if (!claims) return false
    req.auth = claims
    return true
  }
}
`
test('NestJS GraphQL request alias behaves like REST against auth code attaching on that request', () => {
  const gql = (body: string): string => guardFile(`${GQL_REQ}${body}`, GQL_HEAD)
  for (const body of [
    "if (req.headers['x-requested-with'] !== 'XMLHttpRequest') throw new ForbiddenException()\nreturn true",
    "if (req.method !== 'POST') throw new ForbiddenException()\nreturn true",
  ])
    assert.equal(show(verdict([GQL_AUTH, gql(body)])), 'unknown', body)
  const role = "if (req.auth.role !== 'admin') throw new ForbiddenException()\nreturn true"
  assert.equal(show(verdict([GQL_AUTH, gql(role)])), 'proven_enforced+admin')
  assert.equal(show(verdict([gql(role)])), 'unknown', 'no attaching auth code')
  // A REST-plane attach (`req.auth`) is read through the context only when a repo context factory hands the request on under
  // that key; with no factory the context member is just a member path (fail closed).
  assert.equal(
    show(verdict([AUTH_MIDDLEWARE, contextFactory('req'), gql(role)])),
    'proven_enforced+admin',
  )
  assert.equal(show(verdict([AUTH_MIDDLEWARE, gql(role)])), 'unknown', 'no context factory')
  // The context's `.req` read inline / bound is the request too.
  const inline = guardFile(
    "const ctx = GqlExecutionContext.create(context).getContext()\nif (ctx.req.auth.role !== 'admin') throw new ForbiddenException()\nreturn true",
    GQL_HEAD,
  )
  assert.equal(show(verdict([GQL_AUTH, inline])), 'proven_enforced+admin')
  assert.equal(
    show(verdict([GQL_AUTH, inline.replace('.req.auth.role', '.req.headers.role')])),
    'unknown',
  )
})

test('snippet bodies: metadata reads on a free request identifier are no identity; attached principal reads are', () => {
  const principals = collectGuardPrincipals([AUTH_MIDDLEWARE])
  for (const body of [
    "if (req.headers['x-requested-with'] !== 'XMLHttpRequest') throw new ForbiddenException()\nreturn true",
    "if (req.method !== 'POST') return res.status(403).end()\nnext()",
  ])
    assert.equal(show(classifyGuardBody(body, principals)), 'unknown', body)
  const role = "if (req.auth.role !== 'admin') throw new ForbiddenException()\nreturn true"
  assert.equal(show(classifyGuardBody(role, principals)), 'proven_enforced+admin')
  assert.equal(show(classifyGuardBody(role, collectGuardPrincipals([]))), 'unknown')
  // Presence of the attached principal is authentication only.
  assert.equal(
    show(
      classifyGuardBody(
        'if (!req.auth) throw new UnauthorizedException()\nreturn true',
        principals,
      ),
    ),
    'proven_enforced',
  )
})

test('context carrier keys come from the repo context factory, not a member-name table (rename invariance)', () => {
  const read = (key: string): string =>
    guardFile(
      'const ctx = GqlExecutionContext.create(context).getContext()\n' +
        `if (ctx.${key}.auth.role !== 'admin') throw new ForbiddenException()\nreturn true`,
      GQL_HEAD,
    )
  for (const key of ['req', 'httpReq', 'r']) {
    assert.equal(
      show(verdict([AUTH_MIDDLEWARE, contextFactory(key), read(key)])),
      'proven_enforced+admin',
      key,
    )
    assert.deepEqual([...collectGuardPrincipals([contextFactory(key)]).requestHops], [key])
    assert.equal(show(verdict([AUTH_MIDDLEWARE, read(key)])), 'unknown', `${key}: no factory`)
  }
  // The factory's key is the hop, no other name: `{ httpReq: req }` does not make `.req` a request hop.
  assert.equal(show(verdict([AUTH_MIDDLEWARE, contextFactory('httpReq'), read('req')])), 'unknown')
  // A member of the request (`{ user: req.user }`) or a value that is not the request handed to auth code is no carrier.
  for (const factory of [
    'export const gql = (req, res, next) => createHandler({ context: () => ({ httpReq: req.headers }) })(req, res, next)\n',
    'export const gql = (req) => ({ httpReq: req })\n',
  ])
    assert.deepEqual([...collectGuardPrincipals([factory]).requestHops], [], factory)
})

test('a context hop strips only off a plumbed path, never off a member read / attach made straight on the request', () => {
  const factory = contextFactory('httpReq')
  // Read: `req.httpReq.auth.role` on the request itself is not the context's `httpReq` hop.
  const role = "if (req.httpReq.auth.role !== 'admin') throw new ForbiddenException()\nreturn true"
  assert.equal(
    show(classifyGuardBody(role, collectGuardPrincipals([AUTH_MIDDLEWARE, factory]))),
    'unknown',
  )
  // Attach: `req.httpReq.auth = claims` on the next-style request attaches at `httpReq.auth`, not at `auth`.
  const nestedAttach = AUTH_MIDDLEWARE.replace('req.auth = claims', 'req.httpReq.auth = claims')
  const restRole = guardFile(
    `${REQ}if (req.auth.role !== 'admin') throw new ForbiddenException()\nreturn true`,
  )
  assert.equal(show(verdict([AUTH_MIDDLEWARE, factory, restRole])), 'proven_enforced+admin')
  assert.equal(show(verdict([nestedAttach, factory, restRole])), 'unknown')
})

test('a hop strips only off a context carrier: request plumbing (getRequest) already yields the request itself', () => {
  const factory = contextFactory('req')
  const deny = "if (%s.auth.role !== 'admin') throw new ForbiddenException()\nreturn true"
  // Read: a NestJS REST guard reading `req.req.auth.role` off `switchToHttp().getRequest()` is not the context's `req` hop.
  for (const body of [
    REQ + deny.replace('%s', 'req.req'),
    deny.replace('%s', 'context.switchToHttp().getRequest().req'),
  ])
    assert.equal(show(verdict([AUTH_MIDDLEWARE, factory, guardFile(body)])), 'unknown', body)
  // Positive control: the same key read straight off the GraphQL context carrier is the request hop.
  const gql = guardFile(
    `const ctx = GqlExecutionContext.create(context).getContext()\n${deny.replace('%s', 'ctx.req')}`,
    GQL_HEAD,
  )
  assert.equal(show(verdict([AUTH_MIDDLEWARE, factory, gql])), 'proven_enforced+admin')
  // Attach: a guard attaching at `getRequest().req.auth` attaches at `req.auth`, never at the stripped `auth`.
  const attachGuard = `import { JwtService } from '@nestjs/jwt'
export class AGuard implements CanActivate {
  constructor(private readonly jwt: JwtService) {}
  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest()
    const user = await this.jwt.verifyAsync(req.headers.authorization)
    if (!user) throw new UnauthorizedException()
    req.req.auth = user
    return true
  }
}
`
  assert.deepEqual([...collectGuardPrincipals([factory, attachGuard]).paths], ['["req","auth"]'])
  // A context carrier handed on under a key is not the request: that key is no request hop.
  const carrier =
    'export const gql = (req, res, next) =>\n  createHandler({ context: () => ({ c: GqlExecutionContext.create(req).getContext() }) })' +
    '(req, res, next)\n'
  assert.deepEqual([...collectGuardPrincipals([carrier]).requestHops], [])
})

test('a nearer declaration shadows: binding resolution never climbs past it to an outer verified local', () => {
  const attach = (inner: string, decl = 'const'): string =>
    `import { verify } from './auth'\nexport function attach(req, res, next) {\n` +
    `  ${decl} claims = verify(req.headers.authorization, KEY)\n  if (!claims) return res.status(401).end()\n${inner}\n  next()\n}\n`
  const paths = (text: string): string[] => [...collectGuardPrincipals([text]).paths]
  // Positive controls: the verified local itself (const, or a `let` never rebound) attaches a principal.
  assert.deepEqual(paths(attach('  req.user = claims')), ['["user"]'])
  assert.deepEqual(paths(attach('  req.user = claims', 'let')), ['["user"]'])
  for (const text of [
    // Inner uninitialized `let claims;` later assigned a client header: the outer verified `claims` is shadowed.
    attach("  {\n    let claims\n    claims = req.headers['x-claims']\n    req.user = claims\n  }"),
    // The verified `let` itself rebound to a client header before the attach (also inside a callback / destructuring).
    attach("  claims = req.headers['x-claims']\n  req.user = claims", 'let'),
    attach(
      "  audit(() => {\n    claims = req.headers['x-claims']\n  })\n  req.user = claims",
      'let',
    ),
    attach('  ;({ claims } = req.headers)\n  req.user = claims', 'let'),
    // A `for` head / catch variable of the same name shadows the outer binding.
    attach("  for (const claims of req.headers['x-list']) req.user = claims"),
    attach('  try {\n    audit(req)\n  } catch (claims) {\n    req.user = claims\n  }'),
    // A shadowing declaration after the use (TDZ / hoisted var) also stops resolution.
    attach("  {\n    req.user = claims\n    var claims = req.headers['x-claims']\n  }"),
  ])
    assert.deepEqual(paths(text), [], text)
})

test('a returned request read no repo auth code attaches is never vacuous (library-attached principals fail closed)', () => {
  for (const body of [
    `${REQ}return !!req.user`,
    `${REQ}return req.user?.isAdmin`,
    `${REQ}return true && req.session.uid`,
  ]) {
    const ev = verdict([guardFile(body)])
    assert.equal(ev?.verdict, 'unknown', `${show(ev)}: ${body}`)
    assert.equal(collectVacuousGuardNames([{ text: guardFile(body) }]).has('XGuard'), false, body)
  }
  // A return reading no input at all still grants on every path.
  assert.equal(show(verdict([guardFile('return true && this.enabled')])), 'vacuous')
})

test('a guard scan index cut at the file ceiling certifies nothing; a caller-supplied index is read whole', () => {
  const roleGuard = guardFile(
    `${REQ}if (req.auth.role !== 'admin') throw new ForbiddenException()\nreturn true`,
  )
  const files = (head: string, n: number): Array<{ text: string }> =>
    [head, AUTH_MIDDLEWARE, ...Array<string>(n).fill('')].map(text => ({ text }))
  const at = (n: number): GuardBodyEvidence | undefined =>
    collectGuardBodyVerdicts(files(roleGuard, n)).get('XGuard')
  assert.equal(show(at(MAX_VACUOUS_GUARD_FILES - 2)), 'proven_enforced+admin')
  // One file past the ceiling: an unread file may hold an attach / callee definition, so fail closed to unknown.
  assert.equal(show(at(MAX_VACUOUS_GUARD_FILES - 1)), 'unknown')
  // A vacuous body does not depend on the index: still vacuous.
  assert.equal(
    collectGuardBodyVerdicts(files(guardFile('return true'), MAX_VACUOUS_GUARD_FILES)).get('XGuard')
      ?.verdict,
    'vacuous',
  )
  // The caller's own (already budgeted) index is never cut a second time.
  const late = [...Array<string>(MAX_VACUOUS_GUARD_FILES).fill(''), AUTH_MIDDLEWARE].map(text => ({
    text,
  }))
  assert.equal(
    show(collectGuardBodyVerdicts([{ text: roleGuard }], late).get('XGuard')),
    'proven_enforced+admin',
  )
})
