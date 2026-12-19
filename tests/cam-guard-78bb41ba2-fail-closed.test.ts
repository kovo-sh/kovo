/**
 * Guard-anchor role crediting fails CLOSED (hermetic, <5s):
 *   - A disjunctive alternative that names no role (a constant / non-role comparison, an unresolved predicate) admits
 *     without the role, so the role is never credited; a subject that can itself BE the compared constant
 *     (`?? 'x'` / ternary / destructuring default) or is a `typeof` tag is no principal role value.
 *   - A resolved guard definition credits no deny-dominating check that a pass-through of the same function
 *     (`return next()`, `next()`, `return true`) bypasses: an earlier one, a sibling `else` arm, or a trailing one past
 *     a check nested under a condition. Clean twins (plain / multi-role / membership / predicate gates, a pass-through
 *     after the checks, per-callback builder scopes, a try-block pass-through) stay verified.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import ts from 'typescript-v6'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { passThroughBypasses } from '../src/server/discovery/audit/cam-guard-control-flow.ts'

const DENY = 'return res.status(403).end()'
const guard = (name: string, body: readonly string[]): string[] => [
  `function ${name}(req: any, res: any, next: () => void) {`,
  ...body.map(l => `  ${l}`),
  '}',
]
const mount = (name: string, path: string, marker: string): string[] => [
  `export function ${name}Routes(router: any) {`,
  `  router.use(${name})`,
  `  router.post('${path}', h) // ${marker}`,
  '}',
]
const MIDDLEWARE: Readonly<Record<string, readonly string[]>> = {
  earlyPass: [
    'if (req.query.preview) return next()',
    `if (req.user.role !== 'admin') ${DENY}`,
    'next()',
  ],
  earlyNext: [
    'if (req.query.preview) { next() }',
    `if (req.user.role !== 'admin') ${DENY}`,
    'next()',
  ],
  earlyTrue: [
    'if (req.query.preview) return true',
    `if (req.user.role !== 'admin') ${DENY}`,
    'next()',
  ],
  siblingElse: [
    'if (req.user) {',
    `  if (req.user.role !== 'admin') ${DENY}`,
    '} else return next()',
    'next()',
  ],
  nestedThenNext: ['if (req.user) {', `  if (req.user.role !== 'admin') ${DENY}`, '}', 'next()'],
  laterPass: [
    'if (!req.user) return res.status(401).end()',
    `if (req.user.role !== 'admin') ${DENY}`,
    'return next()',
  ],
  elseIfRole: [
    'if (!req.user) return res.status(401).end()',
    `else if (req.user.role !== 'admin') ${DENY}`,
    'next()',
  ],
  elseIfFallthrough: [
    'if (req.query.preview) { req.preview = true }',
    `else if (req.user.role !== 'admin') ${DENY}`,
    'next()',
  ],
  tryPass: [
    'try {',
    `  if (req.user.role !== 'admin') ${DENY}`,
    '  next()',
    '} catch (e) {',
    `  ${DENY}`,
    '}',
  ],
}

const handler = (
  name: string,
  cond: string,
  marker: string,
  pre: readonly string[] = [],
): string[] => [
  `export async function ${name}(req: any) {`,
  ...pre.map(l => `  ${l}`),
  `  if (${cond}) throw new Error('forbidden') // ${marker}`,
  '  return 1',
  '}',
]

const FILES: Readonly<Record<string, readonly string[]>> = {
  'src/routes/pass-through.ts': [
    'const h = (req: any, res: any) => res.status(204).end()',
    ...Object.entries(MIDDLEWARE).flatMap(([name, body]) => guard(name, body)),
    ...Object.keys(MIDDLEWARE).flatMap(name => mount(name, `/api/${name}`, `@${name}`)),
    '',
  ],
  'src/routes/compare.ts': [
    "import { isTrusted } from 'trust-lib'",
    "const MODE = 'dev'",
    'function isAdmin(u: any) {',
    '  if (!u) return false',
    "  return u.role === 'admin'",
    '}',
    ...handler('constAlt', "req.user.role !== 'admin' && MODE !== 'dev'", '@const-alt'),
    ...handler('unknownAlt', "req.user.role !== 'admin' && !isTrusted(req)", '@unknown-alt'),
    ...handler('flagAlt', "req.user.role !== 'admin' && !req.user.superuser", '@flag-alt'),
    ...handler('defaultRole', "role !== 'admin'", '@default-role', [
      "const role = req.user?.role ?? 'admin'",
    ]),
    ...handler('ternaryRole', "role !== 'admin'", '@ternary-role', [
      "const role = req.user ? req.user.role : 'admin'",
    ]),
    ...handler('destructureDefault', "role !== 'admin'", '@destructure-default', [
      "const { role = 'admin' } = req.user",
    ]),
    ...handler('typeofTag', "typeof req.user.role !== 'string'", '@typeof-tag'),
    ...handler(
      'membershipDefault',
      "!['admin', 'owner'].includes(req.user.role ?? 'admin')",
      '@membership-default',
    ),
    ...handler('plainAdmin', "req.user.role !== 'admin'", '@plain-admin'),
    ...handler(
      'eitherRole',
      "req.user.role !== 'admin' && req.user.role !== 'editor'",
      '@either-role',
    ),
    ...handler('membership', "!['admin', 'owner'].includes(req.user.role)", '@membership'),
    ...handler('predicate', '!isAdmin(req.user)', '@predicate'),
    ...handler('localRole', "role !== 'admin'", '@local-role', ['const role = req.user.role']),
    '',
  ],
}

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-guard-fail-closed-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}

function anchorOf(marker: string): string {
  for (const [rel, lines] of Object.entries(FILES)) {
    const i = lines.findIndex(l => l.endsWith(`// ${marker}`))
    if (i >= 0) return `${rel}:${i + 1}`
  }
  throw new Error(`marker ${marker}`)
}

describe('guard-anchor role crediting fails closed', () => {
  const root = repo()
  // Role extraction only: `sibling` skips the target operation binding of the inline handlers.
  const verify = (marker: string) =>
    verifyCamGuardAnchor(root, {
      anchor: anchorOf(marker),
      operationKey: 'POST /api/x',
      scope: 'sibling',
    })
  const route = (name: string) =>
    verifyCamGuardAnchor(root, { anchor: anchorOf(`@${name}`), operationKey: `POST /api/${name}` })

  it('a role-free disjunct or an ambiguous / type-tag subject never credits the compared role', () => {
    for (const marker of [
      '@const-alt',
      '@unknown-alt',
      '@flag-alt',
      '@default-role',
      '@ternary-role',
      '@destructure-default',
      '@typeof-tag',
      '@membership-default',
    ]) {
      const v = verify(marker)
      assert.deepEqual(v, { verified: false, reason: 'no_role_guard_ast' }, marker)
    }
  })

  it('clean twins: plain, multi-role, membership, predicate and local-dataflow role gates still verify', () => {
    for (const [marker, role] of [
      ['@plain-admin', 'admin'],
      ['@either-role', 'editor'],
      ['@membership', 'admin'],
      ['@predicate', 'admin'],
      ['@local-role', 'admin'],
    ] as const) {
      const v = verify(marker)
      assert.equal(v.verified && v.requiredRole, role, `${marker}: ${JSON.stringify(v)}`)
    }
  })

  it('a pass-through the check does not dominate voids a resolved middleware guard', () => {
    for (const name of [
      'earlyPass',
      'earlyNext',
      'earlyTrue',
      'siblingElse',
      'nestedThenNext',
      'elseIfFallthrough',
    ]) {
      const v = route(name)
      assert.deepEqual(v, { verified: false, reason: 'vacuous_guard' }, name)
    }
  })

  it('clean twins: a pass-through after the checks (or an exiting else-if chain) or in the same try keeps the guard', () => {
    for (const name of ['laterPass', 'tryPass', 'elseIfRole']) {
      const v = route(name)
      assert.equal(v.verified && v.requiredRole, 'admin', `${name}: ${JSON.stringify(v)}`)
    }
  })

  it('pass-through scope is per function: one builder callback never bypasses a sibling callback', () => {
    const src = [
      'const p = t.procedure',
      '  .use(({ ctx, next }) => { if (!ctx.user) throw new E(401); return next() })',
      "  .use(({ ctx, next }) => { if (ctx.user.role !== 'admin') throw new E(403); return next() })",
    ].join('\n')
    const sf = ts.createSourceFile('b.ts', src, ts.ScriptTarget.Latest, true)
    const ifs: ts.IfStatement[] = []
    const walk = (n: ts.Node): void => {
      if (ts.isIfStatement(n)) ifs.push(n)
      ts.forEachChild(n, walk)
    }
    walk(sf)
    const bypassed = passThroughBypasses(sf)
    assert.deepEqual(
      ifs.map(n => bypassed(n)),
      [false, false],
    )
  })
})
