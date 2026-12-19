/**
 * Guard-body identity provenance is lexical def-use, not a flat declaration-name map: a local is identity only when EVERY
 * definition of ITS binding (declaration initializer, `=` / `??=` / `||=` / `&&=`, destructuring and loop writes, closures
 * included) agrees it is principal data, and an inner-scope declaration / parameter / catch binding shadows the outer one
 * without clobbering it. A principal local overwritten with request data (or picked by a branch) never certifies a deny.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  collectGuardBodyVerdicts,
  type GuardBodyEvidence,
} from '../src/server/discovery/audit/guard-body-liveness.ts'

/** The repo's own auth middleware: attaches the verified principal at `req.user`. */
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
const show = (e: GuardBodyEvidence | undefined): string =>
  e ? `${e.verdict}${e.admin ? '+admin' : ''}${e.tenant ? '+tenant' : ''}` : 'absent'
const guardClass = (body: string): string =>
  `export class G {\n  async canActivate(context: ExecutionContext) {\n${body}\n  }\n}\n`
const REQ = 'const request = context.switchToHttp().getRequest()\n'
const DENY = "if (role !== 'admin') throw new ForbiddenException()\nreturn true"
const verdictOf = (body: string): string =>
  show(
    collectGuardBodyVerdicts([{ text: AUTH_MIDDLEWARE }, { text: guardClass(REQ + body) }]).get(
      'G',
    ),
  )

const NOT_PROVEN: ReadonlyArray<readonly [string, string]> = [
  // The proof scenario: a principal local later overwritten with request input still read as identity.
  ['plain reassignment', `let role = request.user.role\nrole = request.headers['x-role']\n${DENY}`],
  [
    'nullish assignment',
    `let role = request.user.role\nrole ??= request.headers['x-role']\n${DENY}`,
  ],
  ['or assignment', `let role = request.user.role\nrole ||= request.query.role\n${DENY}`],
  ['and assignment', `let role = request.user.role\nrole &&= request.body.role\n${DENY}`],
  ['compound assignment', `let role = request.user.role\nrole += request.query.suffix\n${DENY}`],
  [
    'branch overwrite',
    `let role = request.user.role\nif (request.headers.x) role = request.headers.x\n${DENY}`,
  ],
  [
    'branch-picked principal',
    `let role = request.user.role\nif (request.query.alt) role = request.user.altRole\n${DENY}`,
  ],
  ['destructuring overwrite', `let role = request.user.role\n;({ role } = request.body)\n${DENY}`],
  [
    'array destructuring overwrite',
    `let role = request.user.role\n;[role] = request.query.roles\n${DENY}`,
  ],
  [
    'loop target overwrite',
    `let role = request.user.role\nfor (role of request.query.list) {}\n${DENY}`,
  ],
  [
    'closure overwrite',
    `let role = request.user.role\nconst pick = () => { role = request.headers.x }\n${DENY}`,
  ],
  [
    'unset then assigned',
    `let role\nrole = request.user.role\nif (request.query.x) role = request.query.x\n${DENY}`,
  ],
  [
    'var redeclared in branch',
    `var role = request.user.role\nif (request.query.x) { var role = request.query.x }\n${DENY}`,
  ],
  [
    'destructuring default from request',
    `const { role = request.headers.x } = request.user\n${DENY}`,
  ],
  [
    'nested destructuring default',
    `const { profile: { role } = request.body } = request.user\n${DENY}`,
  ],
  // Shadowing: an inner principal binding never clobbers the outer request-data binding the check reads.
  [
    'inner block shadow',
    `const role = request.headers['x-role']\n{ const role = request.user.role\nvoid role }\n${DENY}`,
  ],
  [
    'callback parameter shadow',
    "const user = request.user\nconst ok = [request.headers.x].some(user => user.role !== 'admin')\n" +
      'if (!ok) throw new ForbiddenException()\nreturn true',
  ],
  [
    'catch binding shadow',
    `const user = request.user\ntry { load() } catch (user) {\n  if (user.role !== 'admin') throw new ForbiddenException()\n}\nreturn true`,
  ],
  [
    'inner function variable shadow',
    `const role = request.query.role\nfunction f() { var role = request.user.role; return role }\n${DENY}`,
  ],
]
for (const [name, body] of NOT_PROVEN) {
  test(`overwritten or shadowed provenance is not identity: ${name}`, () => {
    assert.equal(verdictOf(body), 'unknown')
  })
}

const PROVEN: ReadonlyArray<readonly [string, string]> = [
  ['declaration only', `const role = request.user.role\n${DENY}`],
  [
    'constant nullish fallback keeps principal',
    `let role = request.user.role\nrole ??= 'guest'\n${DENY}`,
  ],
  [
    'straight-line principal reassignment',
    `let role = request.user.role\nrole = request.user.role\n${DENY}`,
  ],
  [
    'constant destructuring default',
    "const { roles = [] } = request.user\nif (!roles.includes('admin')) throw new ForbiddenException()\nreturn true",
  ],
  [
    'inner binding read inside its own block',
    'const role = request.headers.x\n{ const role = request.user.role\n' +
      "  if (role !== 'admin') throw new ForbiddenException() }\nreturn true",
  ],
  [
    'closure reads outer principal',
    "const user = request.user\nconst ok = () => user.role === 'admin'\n" +
      "if (user.role !== 'admin') throw new ForbiddenException()\nreturn true",
  ],
]
for (const [name, body] of PROVEN) {
  test(`unchanged principal provenance stays identity: ${name}`, () => {
    assert.equal(verdictOf(body), 'proven_enforced+admin')
  })
}
