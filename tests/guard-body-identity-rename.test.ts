/**
 * Guard-body identity is data flow, not vocabulary: `guard-body-liveness.ts` reads a check as identity-bearing only when it
 * reads the guard's OWN parameters (or a local bound from one) outside the caller-supplied selector planes. Alpha-renaming
 * the principal / role identifiers inside the guard (`user` -> `q_1`, `role` -> `k_2`, the parameter itself) never changes a
 * verdict, and identity words on `this` state or a selector plane never certify a deny.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import ts from 'typescript-v6'
import {
  classifyGuardBody,
  collectGuardBodyVerdicts,
  collectGuardPrincipals,
  type GuardBodyEvidence,
} from '../src/server/discovery/audit/guard-body-liveness.ts'

const show = (e: GuardBodyEvidence | undefined): string =>
  e ? `${e.verdict}${e.admin ? '+admin' : ''}${e.tenant ? '+tenant' : ''}` : 'absent'

/** Rename identifier tokens only (AST positions): strings, comments and member names of other identifiers are untouched. */
function renameIdentifiers(source: string, renames: Readonly<Record<string, string>>): string {
  const sf = ts.createSourceFile('g.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const spans: Array<{ readonly start: number; readonly end: number; readonly to: string }> = []
  const visit = (n: ts.Node): void => {
    const to = ts.isIdentifier(n) ? renames[n.text] : undefined
    if (to !== undefined) spans.push({ start: n.getStart(sf), end: n.end, to })
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return spans.reduceRight((acc, s) => acc.slice(0, s.start) + s.to + acc.slice(s.end), source)
}

const guardClass = (body: string): string =>
  `export class G {\n  constructor(private readonly svc: Svc) {}\n  async canActivate(context: ExecutionContext) {\n${body}\n  }\n}\n`
/** The repo's own auth middleware attaching the verified principal; it is renamed with the guard (one repo, one rename). */
const AUTH_MIDDLEWARE = `import { verify } from 'jsonwebtoken'
export function authenticate(req, res, next) {
  try {
    req.user = verify(req.headers.authorization, KEY)
  } catch {
    return res.status(401).end()
  }
  next()
}
`
const verdictOf = (body: string, renames: Readonly<Record<string, string>> = {}): string =>
  show(
    collectGuardBodyVerdicts([
      { text: renameIdentifiers(AUTH_MIDDLEWARE, renames) },
      { text: renameIdentifiers(guardClass(body), renames) },
    ]).get('G'),
  )
const RENAMES = {
  user: 'q_1',
  role: 'k_2',
  roles: 'k_3',
  context: 'c_4',
  request: 'r_5',
  isAdmin: 'isX',
}

const CASES: ReadonlyArray<readonly [string, string]> = [
  // Privilege: a principal read off the parameter, compared with / tested against a fixed value.
  [
    "const request = context.switchToHttp().getRequest()\nif (request.user.role !== 'admin') throw new ForbiddenException()\nreturn true",
    'proven_enforced+admin',
  ],
  [
    'const { user } = context.switchToHttp().getRequest()\nif (!user.roles.includes(Role.ADMIN)) throw new ForbiddenException()\nreturn true',
    'proven_enforced+admin',
  ],
  [
    'const user = context.switchToHttp().getRequest().user\nreturn user?.isAdmin === true',
    'proven_enforced+admin',
  ],
  // Authentication only: presence of the principal read off the parameter.
  [
    'const request = context.switchToHttp().getRequest()\nif (!request.user) throw new UnauthorizedException()\nreturn true',
    'proven_enforced',
  ],
  // Tenant: the principal bound to a caller-supplied selector.
  [
    'const request = context.switchToHttp().getRequest()\nif (request.user.orgId !== request.params.orgId) throw new ForbiddenException()\nreturn true',
    'proven_enforced+tenant',
  ],
  // A delegate fed by the attached principal whose bound result decides.
  [
    'const request = context.switchToHttp().getRequest()\nconst ok = await this.svc.userHasRole(request.user, Role.ADMIN)\nif (!ok) throw new ForbiddenException()\nreturn true',
    'proven_enforced+admin',
  ],
  // 0 FP: a delegate fed only the whole context (no callee body on disk) reads no principal.
  [
    'const ok = await this.svc.userHasRole(context, Role.ADMIN)\nif (!ok) throw new ForbiddenException()\nreturn true',
    'unknown',
  ],
  // 0 FP: identity words on `this` state or on a caller-supplied selector plane are no principal read.
  ["if (this.user.role !== 'admin') throw new ForbiddenException()\nreturn true", 'unknown'],
  [
    "const request = context.switchToHttp().getRequest()\nif (request.body.role !== 'admin') throw new ForbiddenException()\nreturn true",
    'unknown',
  ],
  [
    "const { role } = context.switchToHttp().getRequest().query\nif (role !== 'admin') throw new ForbiddenException()\nreturn true",
    'unknown',
  ],
  // 0 FP: the parameter handed to a discarded call is not a read; the later deny checks no identity.
  [
    'this.svc.audit(context)\nif (!this.svc.enabled) throw new ForbiddenException()\nreturn true',
    'unknown',
  ],
  // Vacuous stays vacuous whatever the principal is called.
  ['const { user } = context.switchToHttp().getRequest()\nreturn true', 'vacuous'],
]

test('guard verdicts are invariant under renaming user / role / the parameter inside the guard', () => {
  for (const [body, expected] of CASES) {
    assert.notEqual(
      renameIdentifiers(body, RENAMES),
      body,
      `rename must touch the fixture: ${body}`,
    )
    assert.equal(verdictOf(body), expected, body)
    assert.equal(verdictOf(body, RENAMES), expected, renameIdentifiers(body, RENAMES))
  }
})

test('snippet bodies take their free identifiers as parameters: renaming the principal keeps the verdict', () => {
  for (const [body, expected] of [
    [
      "if (req.user.role !== 'admin') throw new ForbiddenException()\nreturn true",
      'proven_enforced+admin',
    ],
    // A free principal-shaped name no repo auth code attaches has no provenance: fail closed.
    ['if (!user.isAdmin) throw new ForbiddenException()\nreturn true', 'unknown'],
    ["if (req.body.role !== 'admin') throw new ForbiddenException()\nreturn true", 'unknown'],
  ] as const) {
    const principals = collectGuardPrincipals([AUTH_MIDDLEWARE])
    const renamed = collectGuardPrincipals([renameIdentifiers(AUTH_MIDDLEWARE, RENAMES)])
    assert.equal(show(classifyGuardBody(body, principals)), expected, body)
    assert.equal(show(classifyGuardBody(renameIdentifiers(body, RENAMES), renamed)), expected, body)
  }
})

test('identity is read from the guard parameter: an unbound module value with identity words never certifies', () => {
  // `cfg` is not a parameter of `canActivate`: no principal read, whatever its members are called.
  assert.equal(
    verdictOf("if (cfg.user.role !== 'admin') throw new ForbiddenException()\nreturn true"),
    'unknown',
  )
  // A parameterless guard reading a module-level request is unresolved (fail closed), never proven.
  const noParam =
    "export class G { canActivate() {\nconst req = currentRequest()\nif (req.user.role !== 'a') throw new ForbiddenException()\nreturn true\n} }"
  assert.equal(
    collectGuardBodyVerdicts([{ text: AUTH_MIDDLEWARE }, { text: noParam }]).get('G')?.verdict,
    'unknown',
  )
})
