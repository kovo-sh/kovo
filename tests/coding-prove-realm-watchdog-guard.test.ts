import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { after, describe, it } from 'node:test'
import { pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { spawnAsync } from './helpers/spawn-async.ts'

// Script callbacks a `kovo.*` bridge invokes later (on the host queue) must enter the realm through ONE boundary,
// `VmRejectionScope.call` (`callInRealm` over a realm-compiled trampoline): a direct host-stack call, or `callInRealm` on
// the membrane's HOST wrapper of a script callback (its reaction is a host job), runs script code outside the round's V8
// watchdog, so a spinning callback (or a spinning `message` getter on what it throws) wedges the whole host process.
// Every bridge is pinned: the `kovo.settle` read, the phase blocks, live page options, `afterEach`.

const REPO_ROOT = join(import.meta.dirname, '..')
const CODING_PROVE_DIR = join(REPO_ROOT, 'src/server/verify/coding-prove')
// Hang guard only: a regression never lets the child exit (the spin runs on the host queue).
const CHILD_TIMEOUT_MS = 60_000
const ROUND_TIMEOUT_MS = 200
const moduleUrl = (rel: string) => JSON.stringify(pathToFileURL(join(REPO_ROOT, rel)).href)

/** Every other bridge entering a script callback; `[script, oracle, mode]`, each round must end `sandbox_timeout`. */
const SPINNING_BRIDGES = {
  settleRead: [`await kovo.settle(() => { for (;;) {} })`, 'tenancy_canary', null],
  settleContinuation: [
    `await kovo.settle(async () => { await 0; for (;;) {} })`,
    'tenancy_canary',
    null,
  ],
  settleMessageGetter: [
    `await kovo.settle(() => { throw { get message() { for (;;) {} } } })`,
    'tenancy_canary',
    null,
  ],
  diffControl: [
    `await kovo.control(() => { for (;;) {} })
    await kovo.probe(() => kovo.user('alice').fetch('/r'))`,
    'tenancy_canary',
    null,
  ],
  diffProbeContinuation: [
    `await kovo.control(() => kovo.user('alice').fetch('/r'))
    await kovo.probe(async () => { await 0; for (;;) {} })`,
    'tenancy_canary',
    null,
  ],
  // The callback's own `await` reads `then` once in the realm; every later read hands the result back to the script.
  setupResultThenGetter: [
    `let reads = 0
    await kovo.setup(() => ({ get then() { if (reads++ > 0) for (;;) {} } }))`,
    'tenancy_canary',
    null,
  ],
  pageOptionGetter: [
    `await kovo.user('alice').newPage({ get viewport() { for (;;) {} } })`,
    'tenancy_canary',
    null,
  ],
} as const

/** `afterEach` cleanups run after the script phase: a spinning one is cut by the cleanup grace, the round still ends. */
const SPINNING_AFTER_EACH = {
  afterEachBody: `afterEach(() => { for (;;) {} })`,
  afterEachContinuation: `afterEach(async () => { await 0; for (;;) {} })`,
  afterEachMessageGetter: `afterEach(() => { throw { get message() { for (;;) {} } } })`,
} as const

const spinningChild = `
  const { createCodingProveHost } = await import(${moduleUrl('src/server/verify/coding-prove/index.ts')})
  const { attestedPersonas, proveHostTestPorts } = await import(${moduleUrl('tests/helpers/prove-host-test-ports.ts')})
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'realm-watchdog-guard',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([{ id: 'alice', tenant: 't-a', role: 'member', authenticated: true }]),
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  })
  const rounds = [
    ...Object.entries(${JSON.stringify(SPINNING_BRIDGES)}).map(([n, r]) => [n, ...r]),
    ...Object.entries(${JSON.stringify(SPINNING_AFTER_EACH)}).map(([n, s]) => [n, s, 'tenancy_canary', null]),
  ]
  const out = {}
  for (const [name, script, oracle, mode] of rounds) {
    const started = Date.now()
    const res = await host.runProofScript({
      oracle,
      ...(mode ? { mode } : {}),
      timeoutMs: ${ROUND_TIMEOUT_MS},
      script,
    })
    out[name] = { code: res.reasonCode, confirmed: res.confirmed, elapsedMs: Date.now() - started }
  }
  console.log(JSON.stringify(out))
`

// Started at module load (out of process: it IS the hang guard) so the in-process static guards below overlap it.
const spinningRun = spawnAsync(
  // Module-level teardown (the helper registers a zero-arg group kill; the suite hook supplies no TestContext).
  { after: teardown => after(teardown as () => unknown) },
  process.execPath,
  ['--input-type=module', '-e', spinningChild],
  {
    cwd: REPO_ROOT,
    env: Object.fromEntries(
      Object.entries(process.env).filter(
        ([k]) => k !== 'NODE_TEST_CONTEXT' && k !== 'NODE_OPTIONS',
      ),
    ),
    timeout: CHILD_TIMEOUT_MS,
  },
)
spinningRun.catch(() => undefined)

describe('script callbacks of every kovo.* bridge run under the realm watchdog', () => {
  it('a spinning settle read / block arm / page option / afterEach cleanup never wedges the host', async () => {
    const run = await spinningRun
    assert.equal(run.status, 0, `child wedged or crashed (signal=${run.signal}): ${run.stderr}`)
    const out = JSON.parse(run.stdout.trim().split('\n').at(-1) ?? 'null') as Record<
      string,
      { code: string; confirmed: boolean; elapsedMs: number }
    >
    for (const name of Object.keys(SPINNING_BRIDGES)) {
      assert.equal(out[name]?.code, 'sandbox_timeout', `${name}: ${JSON.stringify(out[name])}`)
    }
    for (const name of Object.keys(SPINNING_AFTER_EACH)) {
      // The script phase succeeded; only the cleanup spun (cut at its grace), so the round settles to a verdict.
      assert.equal(typeof out[name]?.code, 'string', `${name}: ${JSON.stringify(out[name])}`)
      assert.equal(out[name]?.confirmed, false, `${name}: ${JSON.stringify(out[name])}`)
    }
  })
})

/** `p` narrowed by `typeof p === / !== 'function'` (the shape of an `unknown` script callback a bridge accepts). */
function typeofFunctionGuarded(body: ts.Node, name: string): boolean {
  let hit = false
  const visit = (n: ts.Node): void => {
    if (
      ts.isBinaryExpression(n) &&
      ts.isTypeOfExpression(n.left) &&
      ts.isIdentifier(n.left.expression) &&
      n.left.expression.text === name &&
      ts.isStringLiteral(n.right) &&
      n.right.text === 'function'
    ) {
      hit = true
    }
    if (!hit) ts.forEachChild(n, visit)
  }
  visit(body)
  return hit
}

function stripWrappers(e: ts.Expression): ts.Expression {
  let cur = e
  while (
    ts.isParenthesizedExpression(cur) ||
    ts.isAsExpression(cur) ||
    ts.isSatisfiesExpression(cur) ||
    ts.isNonNullExpression(cur)
  ) {
    cur = cur.expression
  }
  return cur
}

/** `name` of the callee a call invokes: `p(..)`, `(p as F)(..)`, `p.call(..)` / `p.apply(..)`, `Reflect.apply(p, ..)`. */
function invokedName(call: ts.CallExpression): string | undefined {
  const callee = stripWrappers(call.expression)
  if (ts.isIdentifier(callee)) return callee.text
  if (!ts.isPropertyAccessExpression(callee)) return undefined
  const target = stripWrappers(callee.expression)
  if (ts.isIdentifier(target) && target.text === 'Reflect' && callee.name.text === 'apply') {
    const first = call.arguments[0]
    const fn = first === undefined ? undefined : stripWrappers(first)
    return fn !== undefined && ts.isIdentifier(fn) ? fn.text : undefined
  }
  if (ts.isIdentifier(target) && (callee.name.text === 'call' || callee.name.text === 'apply'))
    return target.text
  return undefined
}

/** `<param>@<line>` of every direct host-side invocation of a typeof-guarded `unknown` callback parameter. */
function directRealmCallbackCalls(sf: ts.SourceFile): string[] {
  const hits: string[] = []
  const visitFn = (fn: ts.SignatureDeclaration & { readonly body?: ts.Node | undefined }): void => {
    const body = fn.body
    if (body === undefined) return
    const names = new Set<string>()
    for (const p of fn.parameters) {
      const untyped = p.type === undefined || p.type.kind === ts.SyntaxKind.UnknownKeyword
      if (ts.isIdentifier(p.name) && untyped && typeofFunctionGuarded(body, p.name.text))
        names.add(p.name.text)
    }
    if (names.size === 0) return
    const walk = (n: ts.Node): void => {
      // Aliases (`const run = fn as F`) carry the realm callback too.
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
        const init = stripWrappers(n.initializer)
        if (ts.isIdentifier(init) && names.has(init.text)) names.add(n.name.text)
      }
      if (ts.isCallExpression(n)) {
        const name = invokedName(n)
        if (name !== undefined && names.has(name)) {
          const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
          hits.push(`${name}@${line}`)
        }
      }
      ts.forEachChild(n, walk)
    }
    walk(body)
  }
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionLike(n)) visitFn(n as ts.SignatureDeclaration & { body?: ts.Node })
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return hits
}

let codingProveSources: ts.SourceFile[] | undefined
/** Every coding-prove source, parsed by ONE program shared across the static guards. */
function codingProveSourceFiles(): ts.SourceFile[] {
  if (codingProveSources) return codingProveSources
  const files: string[] = []
  const walk = (dir: string): void => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const abs = join(dir, e.name)
      if (e.isDirectory()) walk(abs)
      else if (e.name.endsWith('.ts') && !e.name.endsWith('.d.ts')) files.push(abs)
    }
  }
  walk(CODING_PROVE_DIR)
  const program = ts.createProgram(files, { noResolve: true, noLib: true, allowJs: false })
  codingProveSources = files.map(f => {
    const sf = program.getSourceFile(f)
    assert.ok(sf, `unparsed ${f}`)
    return sf
  })
  return codingProveSources
}

/**
 * Sanctioned direct calls (`<repo path>#<param>`): the realm membrane's host wrapper of a script callback is the
 * callback's one host-side entry. Host bridges never call that wrapper directly; they enter it through
 * `VmRejectionScope.call`, so it runs inside a bounded realm drain.
 */
const SANCTIONED = new Set(['src/server/verify/coding-prove/prove-sandbox-realm-membrane.ts#arg'])

describe('static guard: coding-prove bridges never invoke a realm callback outside callInRealm', () => {
  it('the detector flags the pre-fix direct cell call and its alias', () => {
    const fixture = ts.createSourceFile(
      'fixture.ts',
      [
        'export function bridge(gate: G, fn: unknown) {',
        "  if (typeof fn !== 'function') throw new Error('x')",
        '  const run = fn as (a: unknown) => unknown',
        '  return gate(async () => [await run(1), (fn as F)(2), fn.call(undefined, 3), Reflect.apply(fn, null, [])])',
        '}',
        'export function ok(scope: S, fn: unknown) {',
        "  if (typeof fn !== 'function') throw new Error('x')",
        '  return scope.call(fn as F, [1])',
        '}',
      ].join('\n'),
      ts.ScriptTarget.Latest,
      true,
    )
    assert.deepEqual(directRealmCallbackCalls(fixture), ['run@4', 'fn@4', 'fn@4', 'fn@4'])
  })

  it('no coding-prove source directly invokes a typeof-guarded script callback parameter', () => {
    const violations: string[] = []
    const sanctionedHits = new Set<string>()
    for (const sf of codingProveSourceFiles()) {
      const rel = relative(REPO_ROOT, sf.fileName)
      for (const hit of directRealmCallbackCalls(sf)) {
        const key = `${rel}#${hit.slice(0, hit.indexOf('@'))}`
        if (SANCTIONED.has(key)) sanctionedHits.add(key)
        else violations.push(`${rel}:${hit}`)
      }
    }
    assert.deepEqual(violations, [])
    assert.deepEqual(
      [...SANCTIONED].filter(k => !sanctionedHits.has(k)),
      [],
      'stale sanction',
    )
  })
})

/** The ONE realm boundary module: the only source that may enter realm code through `callInRealm`. */
const REALM_BOUNDARY = 'src/server/verify/coding-prove/vm-rejection-scope.ts'
/** Where `callInRealm` is defined (its declaration is not a call). */
const REALM_PRIMITIVE = 'src/server/verify/coding-prove/prove-realm-microtasks.ts'

/** `<kind>@<line>` of every `callInRealm` call, alias or import in `sf` (any reference that could reach a call). */
function callInRealmReferences(sf: ts.SourceFile): string[] {
  const hits: string[] = []
  const at = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  // `parent` is tracked here: program-built source files carry no parent pointers.
  const visit = (n: ts.Node, parent: ts.Node | undefined): void => {
    if (ts.isImportSpecifier(n) && (n.propertyName ?? n.name).text === 'callInRealm') {
      hits.push(`import@${at(n)}`)
    } else if (ts.isIdentifier(n) && n.text === 'callInRealm' && parent !== undefined) {
      // The declaration itself, an import specifier (reported above) or a member name (reported below) is no extra hit.
      const declared =
        (ts.isFunctionDeclaration(parent) && parent.name === n) ||
        ts.isImportSpecifier(parent) ||
        (ts.isPropertyAccessExpression(parent) && parent.name === n)
      if (!declared) hits.push(`${ts.isCallExpression(parent) ? 'call' : 'ref'}@${at(n)}`)
    } else if (ts.isPropertyAccessExpression(n) && n.name.text === 'callInRealm') {
      hits.push(`member@${at(n)}`)
    }
    ts.forEachChild(n, child => visit(child, n))
  }
  visit(sf, undefined)
  return hits
}

describe('static guard: callInRealm is entered only through the realm boundary (VmRejectionScope.call)', () => {
  it('the detector flags bare calls, aliases, member access and imports', () => {
    const fixture = ts.createSourceFile(
      'fixture.ts',
      [
        "import { callInRealm as enter } from './prove-realm-microtasks.ts'",
        "import * as micro from './prove-realm-microtasks.ts'",
        'export const cleanup = (realm: R, fn: F) => callInRealm(realm, fn, [])',
        'export const alias = callInRealm',
        'export const viaNs = (realm: R, fn: F) => micro.callInRealm(realm, fn, [])',
        'export const ok = (scope: S, fn: F) => scope.call(fn, [])',
      ].join('\n'),
      ts.ScriptTarget.Latest,
      true,
    )
    assert.deepEqual(callInRealmReferences(fixture), ['import@1', 'call@3', 'ref@4', 'member@5'])
  })

  it('no coding-prove source outside the boundary module references callInRealm', () => {
    const violations: string[] = []
    let boundaryCalls = 0
    for (const sf of codingProveSourceFiles()) {
      const rel = relative(REPO_ROOT, sf.fileName)
      const hits = callInRealmReferences(sf)
      if (rel === REALM_BOUNDARY) boundaryCalls += hits.filter(h => h.startsWith('call@')).length
      else if (rel !== REALM_PRIMITIVE) violations.push(...hits.map(h => `${rel}:${h}`))
    }
    assert.deepEqual(
      violations,
      [],
      'bridges must enter script callbacks through VmRejectionScope.call',
    )
    assert.equal(boundaryCalls, 1, 'VmRejectionScope.call is the one callInRealm call site')
  })
})

/** A coding-prove source re-parsed WITH parent pointers (program-built source files carry none). */
function parentedSource(rel: string): ts.SourceFile {
  return ts.createSourceFile(
    rel,
    readFileSync(join(REPO_ROOT, rel), 'utf8'),
    ts.ScriptTarget.Latest,
    true,
  )
}

describe('static guard: script input is snapshotted at its one host boundary before any host read', () => {
  const MEMBRANE = 'src/server/verify/coding-prove/prove-sandbox-realm-membrane.ts'

  /** The parent of every reference to `name` inside `root` (its own declaration excluded). */
  function parentsOfReferences(root: ts.Node, name: string): ts.Node[] {
    const parents: ts.Node[] = []
    const walk = (node: ts.Node): void => {
      const declares =
        ts.isParameter(node.parent) ||
        (ts.isVariableDeclaration(node.parent) && node.parent.name === node)
      const named = ts.isPropertyAccessExpression(node.parent) && node.parent.name === node
      if (ts.isIdentifier(node) && node.text === name && !declares && !named)
        parents.push(node.parent)
      ts.forEachChild(node, walk)
    }
    ts.forEachChild(root, walk)
    return parents
  }

  /** The initializer of the one `const <name> = ...` in `sf`. */
  function initializerOf(sf: ts.SourceFile, name: string): ts.Expression {
    const found: ts.Expression[] = []
    const walk = (node: ts.Node): void => {
      if (ts.isVariableDeclaration(node) && node.name.getText(sf) === name && node.initializer)
        found.push(node.initializer)
      ts.forEachChild(node, walk)
    }
    walk(sf)
    assert.equal(found.length, 1, `one ${name} in ${sf.fileName}`)
    return found[0]!
  }

  it('every host method (user.fetch, page and locator calls) reads script arguments only as toHostArg copies', () => {
    const sf = parentedSource(MEMBRANE)
    // `wrapFn` is the one realm wrapper of a host method: its realm `args` leave it only as `args.map(toHostArg)`.
    const reads = parentsOfReferences(initializerOf(sf, 'wrapFn'), 'args').map(parent =>
      parent.parent.getText(sf),
    )
    assert.deepEqual(reads, ['args.map(toHostArg)'], 'wrapFn reads a raw realm argument')
    // Every object argument is the materialized copy (each getter read once, in the realm call frame).
    const toHostArg = initializerOf(sf, 'toHostArg')
    assert.ok(ts.isArrowFunction(toHostArg) && ts.isConditionalExpression(toHostArg.body))
    const object = toHostArg.body.whenFalse
    assert.ok(ts.isConditionalExpression(object))
    assert.equal(object.condition.getText(sf), "arg !== null && typeof arg === 'object'")
    assert.equal(object.whenTrue.getText(sf), 'materializeRealmArgument(arg, argIdentity)')
  })

  it('no host code calls a realm Blob / FormData reader (bodies resolve from realm-pushed host snapshots)', () => {
    const violations: string[] = []
    for (const program of codingProveSourceFiles()) {
      const file = relative(REPO_ROOT, program.fileName)
      const sf = program
      const visit = (node: ts.Node): void => {
        if (
          ts.isCallExpression(node) &&
          ts.isPropertyAccessExpression(node.expression) &&
          ['formParts', 'blob'].includes(node.expression.name.text)
        ) {
          violations.push(`${file}:${sf.getLineAndCharacterOfPosition(node.getStart()).line + 1}`)
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    assert.deepEqual(violations, [], 'a host module calls a realm binary reader')
  })
})
