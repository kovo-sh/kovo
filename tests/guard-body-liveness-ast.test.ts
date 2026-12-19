/**
 * AST guard-body liveness: `guard-body-liveness.ts` reads guard / middleware / callee bodies from the TypeScript AST, so
 * comments and string / template literals can never spoof a check, a deny exit, an early return, or an identity signal, and
 * nested multi-line `if` / `try` control flow is followed exactly (constant branches, abrupt completions, syntax errors fail
 * closed). Each case pins the verdict the old line/regex scanner got wrong, plus a clean twin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript-v6'
import {
  classifyGuardBody,
  collectGuardBodyVerdicts,
  collectVacuousGuardNames,
  isVacuousGuardLabel,
} from '../src/server/discovery/audit/guard-body-liveness.ts'
import { AUTH_WIRING, WIRED_PRINCIPALS } from './helpers/guard-principal-wiring.ts'

type Ev = ReturnType<typeof classifyGuardBody>
const show = (e: Ev): string => `${e.verdict}${e.admin ? '+admin' : ''}${e.tenant ? '+tenant' : ''}`
const verdictOf = (body: string): string => show(classifyGuardBody(body, WIRED_PRINCIPALS))
const ADMIN = 'proven_enforced+admin'
const DENY = 'if (!req.user?.isAdmin) throw new ForbiddenException()'

test('commented-out code never counts: a commented early return hides no live deny, a commented deny proves nothing', () => {
  // A mid-line block comment holding `return true` is not an exit: the deny after it is live.
  assert.equal(
    verdictOf(
      `const req = ctx.switchToHttp().getRequest() /* legacy:\nreturn true\n*/\n${DENY}\nreturn true`,
    ),
    ADMIN,
  )
  // A deny that exists only inside comments leaves a grant-only body: vacuous, never proven.
  for (const body of [
    'if (!req.user?.isAdmin) { /* throw new ForbiddenException() */ }\nreturn true',
    'if (!req.user?.isAdmin) return true // return false\nreturn true',
    '// if (!req.user?.isAdmin) throw new ForbiddenException()\nreturn true',
  ])
    assert.equal(verdictOf(body), 'vacuous', body)
  // Identity vocabulary in a comment never turns an unrelated deny into an identity check.
  for (const body of [
    'if (!this.enabled /* req.user.role */) throw new ForbiddenException()\nreturn true',
    'this.audit(ctx) // checks req.user.role\nif (!this.enabled) throw new ForbiddenException()\nreturn true',
  ])
    assert.equal(verdictOf(body), 'unknown', body)
  // Clean twin: the same check written as code is proven.
  assert.equal(verdictOf(`${DENY}\nreturn true`), ADMIN)
})

test('string and template literals never spoof exits, denies or identity (`return 403` in a string is data)', () => {
  assert.equal(verdictOf("const hint = 'return res.status(403)'\nreturn true"), 'vacuous')
  assert.equal(
    verdictOf('const hint = "return false; throw new ForbiddenException()"\nreturn true'),
    'vacuous',
  )
  // A template line reading `return true` is not an exit: the deny after the template stays live.
  assert.equal(verdictOf(`const note = \`\nreturn true\n\`\n${DENY}\nreturn true`), ADMIN)
  // Identity words inside a multi-line template are not an identity check.
  assert.equal(
    verdictOf(
      'this.audit(`\n  user denied\n`)\nif (!this.enabled) throw new ForbiddenException()\nreturn true',
    ),
    'unknown',
  )
  // A string status is not a 401/403 literal; a numeric one is.
  assert.equal(verdictOf("if (!req.user) return res.status('403').end()\nnext()"), 'unknown')
  assert.equal(verdictOf('if (!req.user) return res.status(403).end()\nnext()'), 'proven_enforced')
})

test('multi-line nested if / try guards are followed by control flow, not by line shape', () => {
  const nested = `const req = ctx.switchToHttp().getRequest()
try {
  if (req.user) {
    if (
      req.user.role !==
        Role.ADMIN
    ) {
      throw new ForbiddenException()
    }
  }
} catch (err) {
  throw err
}
return true`
  assert.equal(verdictOf(nested), ADMIN)
  // Dead branches: a deny nested in `if (false) { try { .. } }` is never live.
  assert.equal(
    verdictOf(
      'if (false) {\n  try {\n    if (req.user.role !== Role.ADMIN) throw new ForbiddenException()\n  } finally {}\n}\nreturn true',
    ),
    'vacuous',
  )
  // Abrupt completion across lines / branches makes the later deny unreachable.
  assert.equal(verdictOf(`if (true) {\n  return true\n}\n${DENY}\nreturn true`), 'vacuous')
  assert.equal(
    verdictOf(
      'if (req.user.isAdmin) { return true } else { return true }\nthrow new ForbiddenException()',
    ),
    'vacuous',
  )
  assert.equal(
    verdictOf(`try {\n  return true\n} catch (e) {\n  return true\n}\n${DENY}`),
    'vacuous',
  )
  // Clean twins: a one-sided return or a swallowing catch keeps the later deny live.
  assert.equal(
    verdictOf(`if (req.headers.bypass) {\n  return true\n}\n${DENY}\nreturn true`),
    ADMIN,
  )
  assert.equal(
    verdictOf(
      `try {\n  await this.audit(req)\n  return true\n} catch (e) {}\n${DENY}\nreturn true`,
    ),
    ADMIN,
  )
  // A throw inside a callback is not a deny exit of the guard (the callee of an unknown call decides).
  assert.equal(
    verdictOf(
      'roles.forEach(r => { if (r !== Role.ADMIN) throw new ForbiddenException() })\nreturn true',
    ),
    'unknown',
  )
  // A deny inside a switch case is a real (live) exit; case labels are not comparisons, so no privilege subject is claimed.
  assert.equal(
    verdictOf(
      'switch (req.user.role) {\n  case Role.ADMIN:\n    return true\n  default:\n    throw new ForbiddenException()\n}',
    ),
    'proven_enforced',
  )
  assert.equal(
    verdictOf(
      'switch (req.user.role) {\n  default:\n    return true\n    throw new ForbiddenException()\n}',
    ),
    'vacuous',
  )
})

test('fail closed: syntax errors, plumbing-shaped declarations hiding calls, and `next()` callees never certify', () => {
  assert.equal(
    verdictOf(`if (!req.user?.isAdmin) throw new ForbiddenException(\nreturn true`),
    'unknown',
  )
  assert.equal(
    verdictOf('} if (!req.user?.isAdmin) throw new ForbiddenException()\nreturn true'),
    'unknown',
  )
  // A call hidden behind context plumbing may decide: never vacuous.
  assert.equal(
    verdictOf('const req = ctx.getContext() && this.svc.assertAdmin()\nreturn true'),
    'unknown',
  )
  assert.equal(verdictOf('const req = ctx.switchToHttp().getRequest()\nreturn true'), 'vacuous')
  // A callee that merely continues (`next()`) does not deny by throwing: a discarded result stays unknown.
  const guard =
    'export class G { async canActivate(ctx) {\n  await this.svc.assertAdminOrNext(ctx.user, () => {})\n  return true\n} }'
  const nextCallee =
    'export class S { assertAdminOrNext(user, next) {\n  if (user.role !== Role.ADMIN) return false\n  next()\n} }'
  const throwCallee =
    'export class S { assertAdminOrNext(user, next) {\n  if (user.role !== Role.ADMIN) throw new ForbiddenException()\n  next()\n} }'
  assert.equal(
    collectGuardBodyVerdicts([{ text: AUTH_WIRING }, { text: guard }, { text: nextCallee }]).get(
      'G',
    )?.verdict,
    'unknown',
  )
  assert.equal(
    show(
      collectGuardBodyVerdicts([{ text: AUTH_WIRING }, { text: guard }, { text: throwCallee }]).get(
        'G',
      )!,
    ),
    ADMIN,
  )
  // A commented-out callee definition is not a definition.
  assert.equal(
    collectGuardBodyVerdicts([
      { text: AUTH_WIRING },
      { text: guard },
      { text: `/*\n${throwCallee}\n*/` },
    ]).get('G')?.verdict,
    'unknown',
  )
})

test('guard / middleware indexing reads declarations from the AST, never from comments or strings', () => {
  const middleware = `function requireAdmin(req, res, next) {
  // if (!req.user.isAdmin) return res.status(403).end()
  next()
}
/* function requireOwner(req, res, next) { if (req.user.role !== 'owner') return res.status(403).end(); next() } */
const label = "class FakeGuard { canActivate() { return true } }"
`
  const index = collectVacuousGuardNames([{ text: middleware }])
  assert.deepEqual([...index.verdicts.keys()], ['requireAdmin'])
  assert.equal(index.verdicts.get('requireAdmin')?.verdict, 'vacuous')
  // Guard-like identifiers inside a string in the label are not guard references.
  assert.equal(isVacuousGuardLabel("UseGuards(requireAdmin, 'note: RealGuard')", index), true)
  assert.equal(isVacuousGuardLabel('UseGuards(requireAdmin, RealGuard)', index), false)
})

test('middleware is recognized by structure (binds `next` and calls it), never by its name', () => {
  // Recall: an opaque-named function that calls its `next` is middleware and its vacuous body is indexed.
  const opaque = collectVacuousGuardNames([
    { text: 'function m_e5(req, res, next) {\n  const sid = req.cookies.s\n  next()\n}' },
  ])
  assert.equal(opaque.verdicts.get('m_e5')?.verdict, 'vacuous')
  assert.equal(isVacuousGuardLabel('router.use(m_e5)', opaque), true)
  // Clean twin: a `require*` helper that never calls `next` (or only a nested callback's own `next`) gets NO verdict.
  const helpers = collectVacuousGuardNames([
    {
      text: `function requireAdmin(req, res, next) {
  return true
}
const requireOwner = (req, res, next) => {
  run((next) => next())
  return true
}
`,
    },
  ])
  assert.deepEqual([...helpers.verdicts.keys()], [])
  assert.equal(isVacuousGuardLabel('requireAdmin', helpers), false)
  // An unresolved guard factory nested beside a vacuous guard is still a reference (fail closed: the label is kept).
  assert.equal(isVacuousGuardLabel("UseGuards(AuthGuard('jwt'), m_e5)", opaque), false)
})

test('static guard: guard-body-liveness.ts has no regex (identity is parameter data flow, not vocabulary)', () => {
  const path = new URL('../src/server/discovery/audit/guard-body-liveness.ts', import.meta.url)
  const sf = ts.createSourceFile('g.ts', readFileSync(path, 'utf8'), ts.ScriptTarget.Latest, true)
  const regexes: string[] = []
  const visit = (n: ts.Node): void => {
    if (n.kind === ts.SyntaxKind.RegularExpressionLiteral) regexes.push(n.getText(sf).slice(0, 24))
    if (
      (ts.isNewExpression(n) || ts.isCallExpression(n)) &&
      ts.isIdentifier(n.expression) &&
      n.expression.text === 'RegExp'
    )
      regexes.push(n.getText(sf).slice(0, 24))
    ts.forEachChild(n, visit)
  }
  visit(sf)
  // c81 L1: no identifier-vocabulary regex (identity signals come from the guard's own parameters) and no guard-NAME regex.
  assert.deepEqual(regexes, [])
})

test('structural shapes replace vocabulary: deny status class, membership shape, context-threading metadata, discarded calls', () => {
  // A 4xx literal handed to any method of a name chain is a deny exit (status grammar, not a method-name list); 2xx is not.
  for (const exit of ['res.status(403).end()', 'reply.code(401).send()', 'res.respondWith(404)'])
    assert.equal(verdictOf(`if (!req.user) return ${exit}\nnext()`), 'proven_enforced', exit)
  assert.equal(verdictOf('if (!req.user) return res.status(200).end()\nnext()'), 'unknown')
  // Membership is a tested identity-vs-constant relation, whatever the method is called.
  const checks = [
    "req.user.roles.indexOf('admin') < 0",
    '!req.user.grants.holds(Role.ADMIN)',
    "!['a', 'b'].some2(req.user.tier)",
  ]
  for (const check of checks)
    assert.equal(verdictOf(`if (${check}) throw new Error()\nreturn true`), ADMIN, check)
  // Compared against request data, a keyed read is a tenant binding, never a privilege partition.
  const keyed =
    "const { orgId } = req.params\nif (req.user.get('org') !== orgId) throw new Error()\nreturn true"
  assert.equal(verdictOf(keyed), 'proven_enforced+tenant')
  // Instance metadata handed only constants and context accessors threads the context: a grant-only body stays vacuous,
  // whatever the field or method is named; handing it request data is an unknown call.
  for (const read of [
    'this.reflector.get(KEY, ctx.getHandler())',
    'this.meta.lookup(KEY, [ctx.getHandler(), ctx.getClass()])',
  ])
    assert.equal(
      verdictOf(`const roles = ${read}\nif (!roles) return true\nreturn true`),
      'vacuous',
      read,
    )
  const fed =
    'const roles = this.meta.lookup(KEY, ctx.switchToHttp().getRequest().user)\nif (!roles) return true\nreturn true'
  assert.equal(verdictOf(fed), 'unknown')
  // A discarded call may throw: a logging statement leaves the body unknown (fail closed), never vacuous.
  assert.equal(
    verdictOf(
      "const req = ctx.switchToHttp().getRequest()\nconsole.log('x', req.user)\nreturn true",
    ),
    'unknown',
  )
})

test('an instance call handed the request itself is a bound delegate that may decide, never context-threading metadata', () => {
  // Handing the request (or the invocation arguments) to an instance method makes it a delegate: unknown, never vacuous.
  for (const call of [
    'this.authz.assertCanAccess(KEY, ctx.switchToHttp().getRequest())',
    'this.authz.assertCanAccess(ctx.switchToHttp().getRequest())',
    'this.authz.assertCanAccess(KEY, ctx.getArgs())',
    'this.authz.assertCanAccess(KEY, ctx.getArgByIndex(0))',
    'this.authz.assertCanAccess(KEY, [ctx.getHandler(), ctx.switchToHttp().getRequest()])',
  ]) {
    assert.equal(verdictOf(`const ok = ${call}\nreturn true`), 'unknown', call)
    assert.equal(verdictOf(`const ok = await ${call}\nreturn true`), 'unknown', `await ${call}`)
  }
  // Clean twin: handed only constants and handler metadata, the read still threads the context.
  assert.equal(
    verdictOf('const ok = this.meta.lookup(KEY, [ctx.getHandler(), ctx.getClass()])\nreturn true'),
    'vacuous',
  )
  // Repo level: the guard is not indexed vacuous, so its throwing callee stays a restriction.
  const guard = `class AccessGuard {
  canActivate(ctx) {
    const ok = this.authz.assertCanAccess(KEY, ctx.switchToHttp().getRequest())
    return true
  }
}
class AuthzService {
  assertCanAccess(key, req) {
    if (!req.user.isAdmin) throw new ForbiddenException()
    return true
  }
}
`
  const index = collectVacuousGuardNames([{ text: guard }])
  assert.notEqual(index.verdicts.get('AccessGuard')?.verdict, 'vacuous')
  assert.equal(index.has('AccessGuard'), false)
})
