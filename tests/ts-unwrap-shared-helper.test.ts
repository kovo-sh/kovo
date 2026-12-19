/**
 * QA f3b5be6b6: every `scripts/**` AST gate peels `(x)`, `as`, `satisfies`, `x!` and `<T>x` through the one shared
 * primitive (`scripts/lib/ts-unwrap-expression.mts`); `scripts/check-no-private-ts-unwrap.mts` rejects a private
 * unwrap loop; and each migrated gate rejects the `x!` and `<T>x` wrapped forms of its own banned pattern.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { runCheck, scanSource } from '../scripts/check-no-private-ts-unwrap.mts'
import {
  isTransparentExpressionWrapper,
  unwrapExpression,
  unwrapExpressionUntil,
  unwrapParentheses,
} from '../scripts/lib/ts-unwrap-expression.mts'

const ROOT = join(import.meta.dirname, '..')
const GUARD = join(ROOT, 'scripts', 'check-no-private-ts-unwrap.mts')

/** The initializer of `const v = <expr>` in a `.ts` file. */
const initOf = (expr: string): ts.Expression => {
  const sf = ts.createSourceFile('x.ts', `const v = ${expr}`, ts.ScriptTarget.Latest, true)
  const stmt = sf.statements[0] as ts.VariableStatement
  return stmt.declarationList.declarations[0]!.initializer!
}

const withTree = <T>(files: Record<string, string>, fn: (root: string) => T): T => {
  const root = mkdtempSync(join(tmpdir(), 'ts-unwrap-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return fn(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

describe('unwrapExpression (shared primitive)', () => {
  for (const expr of [
    'target',
    '(target)',
    'target!',
    '<any>target',
    'target as any',
    'target satisfies unknown',
    '((<any>(target as unknown)!) satisfies unknown)!',
    '(<T>(<U>target!)!)',
    '((target) as any as string)!',
  ]) {
    test(`peels ${expr}`, () => {
      const inner = unwrapExpression(initOf(expr))
      assert.ok(ts.isIdentifier(inner), `${expr} -> ${ts.SyntaxKind[inner.kind]}`)
      assert.equal(inner.text, 'target')
    })
  }

  test('leaves non-wrappers (await, call, element access) alone', () => {
    for (const expr of ['await target', 'target()', 'target[0]', '!target']) {
      const e = initOf(expr)
      assert.equal(unwrapExpression(e), e, expr)
    }
  })

  test('isTransparentExpressionWrapper covers exactly the five runtime-erased wrappers', () => {
    const kinds = ['(x)', 'x!', '<T>x', 'x as T', 'x satisfies T'].map(e => initOf(e))
    assert.ok(kinds.every(isTransparentExpressionWrapper))
    for (const e of ['await x', 'x()', 'typeof x', 'void x', 'x?.y'])
      assert.equal(isTransparentExpressionWrapper(initOf(e)), false, e)
  })

  test('unwrapExpressionUntil stops at the wrapper the gate reads (a cast) and peels the rest', () => {
    const isCast = (w: ts.Node) => ts.isAsExpression(w) || ts.isTypeAssertionExpression(w)
    const cast = unwrapExpressionUntil(initOf('((target as Brand)!) satisfies unknown'), isCast)
    assert.ok(ts.isAsExpression(cast))
    const angle = unwrapExpressionUntil(initOf('(<Brand>target)!'), isCast)
    assert.ok(ts.isTypeAssertionExpression(angle))
  })

  test('unwrapParentheses peels grouping only', () => {
    const e = unwrapParentheses(initOf('((target!))'))
    assert.ok(ts.isNonNullExpression(e))
  })
})

describe('check-no-private-ts-unwrap', () => {
  const scan = (text: string) =>
    scanSource(
      'scripts/check-x.ts',
      ts.createSourceFile('x.ts', text, ts.ScriptTarget.Latest, true),
    )

  test('rejects a private while-loop unwrap (missing `x!` / `<T>x`)', () => {
    const hits = scan(
      [
        `import ts from 'typescript-v6'`,
        `function unwrap(e: ts.Expression) {`,
        `  while (ts.isParenthesizedExpression(e) || ts.isAsExpression(e)) e = e.expression`,
        `  return e`,
        `}`,
      ].join('\n'),
    )
    assert.deepEqual(
      hits.map(h => h.line),
      [3],
    )
  })

  test('rejects a single-wrapper recursive peel, a ternary peel and an api.* receiver', () => {
    assert.equal(
      scan(
        `const f = (e) => { if (ts.isParenthesizedExpression(e)) return f(e.expression); return e }`,
      ).length,
      1,
    )
    assert.equal(scan(`const f = (e) => ts.isNonNullExpression(e) ? f(e.expression) : e`).length, 1)
    assert.equal(
      scan(`function f(api, e) { while (api.isTypeAssertionExpression(e)) e = e.expression }`)
        .length,
      1,
    )
  })

  test('rejects a wrapper-predicate table and a `||` wrapper set', () => {
    assert.deepEqual(
      scan(`const W = [ts.isParenthesizedExpression, ts.isAsExpression]`).map(h => h.rule),
      ['private-wrapper-table'],
    )
    assert.deepEqual(
      scan(`const isW = (n) => ts.isParenthesizedExpression(n) || ts.isNonNullExpression(n)`).map(
        h => h.rule,
      ),
      ['private-wrapper-set'],
    )
  })

  test('rejects SyntaxKind comparisons and switch cases that peel', () => {
    assert.equal(
      scan(`function f(e) { while (e.kind === ts.SyntaxKind.NonNullExpression) e = e.expression }`)
        .length,
      1,
    )
    assert.equal(
      scan(
        `function f(e) { switch (e.kind) { case SyntaxKind.AsExpression: return f(e.expression) } }`,
      ).length,
      1,
    )
  })

  test('rejects an outward wrapper walk over `.parent`', () => {
    assert.equal(
      scan(
        `function f(n) { while (n.parent && ts.isParenthesizedExpression(n.parent)) n = n.parent }`,
      ).length,
      1,
    )
  })

  test('allows cast classification that reads `.type`, negated tests and the shared helper', () => {
    assert.deepEqual(
      scan(
        [
          `if (ts.isAsExpression(n) || ts.isTypeAssertionExpression(n)) check(n.type)`,
          `if (!ts.isParenthesizedExpression(node)) return false`,
          `const k = ts.isAsExpression(node) ? 'as-cast' : 'angle-cast'`,
          `const e = unwrapExpression(x)`,
          `while (isTransparentExpressionWrapper(p)) p = p.parent`,
        ].join('\n'),
      ),
      [],
    )
  })

  test('scans scripts/** recursively but never the shared helper', () => {
    const loop = `while (ts.isNonNullExpression(e)) e = e.expression\n`
    withTree(
      {
        'scripts/lib/ts-unwrap-expression.mts': loop,
        'scripts/static-invariants/x.mts': loop,
        'scripts/ok.ts': `const e = unwrapExpression(x)\n`,
      },
      root => {
        assert.deepEqual(
          runCheck(root).map(v => v.file),
          ['scripts/static-invariants/x.mts'],
        )
      },
    )
  })

  test('real process: fails closed on a private loop, passes on a clean tree, and the repo is clean', () => {
    withTree({ 'scripts/check-x.mts': `while (ts.isAsExpression(e)) e = e.expression\n` }, root => {
      const r = spawnSync(process.execPath, [GUARD, '--root', root], { encoding: 'utf8' })
      assert.equal(r.status, 1, r.stderr)
      assert.ok(r.stderr.includes('scripts/check-x.mts:1 private-unwrap-step'), r.stderr)
    })
    withTree({ 'scripts/check-x.mts': `const e = unwrapExpression(x)\n` }, root => {
      const r = spawnSync(process.execPath, [GUARD, '--root', root, '--json'], { encoding: 'utf8' })
      assert.equal(r.status, 0, r.stderr)
      assert.deepEqual(JSON.parse(r.stdout), { violations: [] })
    })
    // No wall-clock bound: under merge-gate contention a fixed cap fails a correct guard (the harness budget is the clock).
    const live = spawnSync(process.execPath, [GUARD], { cwd: ROOT, encoding: 'utf8' })
    assert.equal(live.status, 0, live.stderr)
  })
})

/**
 * Each migrated gate, fed the `x!` and `<T>x` wrapped forms of its own banned (or recognized) pattern. Before the
 * shared primitive most of these passed the gate silently (the private loop skipped one wrapper or both).
 */
describe('migrated gates reject the `x!` and `<T>x` wrapped forms of their banned patterns', () => {
  test('kernel-verdict-tripwire: verdict-returning arrow behind `!` / `<T>`', async () => {
    const { scanSourceForVerdictTripwires } = await import('../scripts/kernel-verdict-tripwire.ts')
    const src = [
      'export const a = ((): OracleVerdict => null as never)!',
      'export const b = <any>((): OracleVerdict => null as never)',
    ].join('\n')
    assert.deepEqual(
      scanSourceForVerdictTripwires('src/server/x.ts', src).map(h => `${h.rule}:${h.context}`),
      ['verdict-return-type:a', 'verdict-return-type:b'],
    )
  })

  test('check-budget-single-source: budget primitive callee behind `!` / `<T>`', async () => {
    const { checkBudgetSingleSource } = await import('../scripts/check-budget-single-source.ts')
    const src = [
      'export const a = resolveV9GlobalTurnBudget!({})',
      'export const b = (<any>resolveV9GlobalTurnBudget)({})',
    ].join('\n')
    withTree({ 'src/server/engine/x.ts': src }, root => {
      const hits = checkBudgetSingleSource(root).violations.filter(
        v => v.rule === 'primitive-call-outside-resolver',
      )
      assert.deepEqual(
        hits.map(v => v.line),
        [1, 2],
      )
    })
  })

  test('cutover-manifest-check: call pattern and container initializer behind `!` / `<T>`', async () => {
    const { evaluateDeliverableCheck } = await import('../scripts/lib/cutover-manifest-check.mts')
    const files = {
      'src/v.ts': 'declare const kovo: any\nkovo.mint!(1);\n(<any>kovo.mint)(1)\n',
      'src/c.ts': 'export const A = <any>{ mint: 1 }\nexport const B = { mint: 1 }!\n',
    }
    const root = mkdtempSync(join(tmpdir(), 'ts-unwrap-'))
    try {
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(dirname(join(root, rel)), { recursive: true })
        writeFileSync(join(root, rel), text)
      }
      const failures = await evaluateDeliverableCheck(
        {
          must_exist: [],
          must_not_exist: [
            { kind: 'call_pattern', glob: 'src/**/*.ts', callee: 'kovo.mint' },
            { kind: 'member', file: 'src/c.ts', container: 'A', name: 'mint' },
            { kind: 'member', file: 'src/c.ts', container: 'B', name: 'mint' },
          ],
        },
        root,
      )
      assert.deepEqual(
        failures.map(f => `${f.code} ${f.detail}`),
        [
          'DELIVERABLE_NOT_DELETED call sites: src/v.ts:2, src/v.ts:3',
          'DELIVERABLE_NOT_DELETED member declared',
          'DELIVERABLE_NOT_DELETED member declared',
        ],
      )
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  test('check-lossless-binding-firewall: raw JSON.parse alias and folded query entries', async () => {
    const { scanRawJsonParse, scanLossyBindingReads } =
      await import('../scripts/check-lossless-binding-firewall.ts')
    const rel = 'src/server/verify/coding-prove/bind.ts'
    assert.deepEqual(
      scanRawJsonParse(rel, 'const a = JSON!.parse\nconst b = (<any>JSON).parse\n').map(
        f => f.line,
      ),
      [1, 2],
    )
    const entries = [
      'const a = Object.fromEntries(url.searchParams!.entries())',
      'const b = Object.fromEntries((<any>url.searchParams).entries())',
    ].join('\n')
    assert.deepEqual(
      scanLossyBindingReads(rel, entries).map(f => `${f.rule}:${f.line}`),
      ['folded-query-entries:1', 'folded-query-entries:2'],
    )
  })

  test('lossless-binding-json-first-body: JSON-first body behind `!` / `<T>`', async () => {
    const { scanJsonFirstBody } = await import('../scripts/lib/lossless-binding-json-first-body.ts')
    const rel = 'src/server/kernel/oracles/planted-body.ts'
    const src =
      'const a = boundedCanonicalJson(b.json!)\nconst c = boundedCanonicalJson(<any>b.json)\n'
    const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
    assert.deepEqual(
      scanJsonFirstBody(rel, sf).map(h => h.line),
      [1, 2],
    )
  })

  test('check-no-arbitrary-caps: literal slice cap behind `!` / `<T>`', async () => {
    const { scanArbitraryCapsSource } = await import('../scripts/check-no-arbitrary-caps.ts')
    for (const cap of ['5!', '<number>5', '(5)!']) {
      const src = `export const f = (items: Lead[]) => items.slice(0, ${cap})\n`
      assert.deepEqual(
        scanArbitraryCapsSource(src, { serverRel: 'engine/x.ts' }).hits.map(h => h.rule),
        ['ARBITRARY-SLICE'],
        cap,
      )
    }
    const callee = 'export const f = (items: Lead[]) => (<any>items.slice)(0, 5)\n'
    assert.deepEqual(
      scanArbitraryCapsSource(callee, { serverRel: 'engine/x.ts' }).hits.map(h => h.rule),
      ['ARBITRARY-SLICE'],
    )
  })

  test('check-exhaustive: guarded union sources declared behind `!` / `<T>`', async () => {
    const { loadDefaultGuardedUnions } = await import('../scripts/check-exhaustive.ts')
    const files = {
      'src/domain/verification.ts': [
        "export const findingStatuses = <const>['open', 'closed']",
        "export const dynamicRetestVerdicts = ['a', 'b']!",
      ].join('\n'),
      'src/step-status.ts': 'export const STEP_STATUS = <any>{ pending: 1, done: 2 }\n',
    }
    withTree(files, root => {
      assert.deepEqual(
        loadDefaultGuardedUnions(root)
          .map(s => `${s.name}=${s.members.join('|')}`)
          .sort(),
        ['ChainStepStatus=pending|done', 'DynamicRetestVerdict=a|b', 'FindingStatus=open|closed'],
      )
    })
  })

  test('check-seam-reachability: schema tool names behind `!` / `<T>` resolve', async () => {
    const { collectSchemaTools } = await import('../scripts/check-seam-reachability.ts')
    const surface = [
      "export const CODING_SWARM_TOOLS = [{ name: 'bash'! }, { name: <string>'board' }, <any>{ name: 'x' }]",
    ].join('\n')
    withTree({ 'src/server/engine/coding-swarm/tool-surface.ts': surface }, root => {
      const tools = collectSchemaTools(root)
      assert.deepEqual([...tools.names.keys()], ['bash', 'board', 'x'])
      assert.deepEqual(tools.violations, [])
    })
  })

  test('check-handle-teardown: handle bound or cleared through `!` / `<T>` is torn down', async () => {
    const { scanHandleTeardownSource } = await import('../scripts/check-handle-teardown.ts')
    const rules = (src: string) => scanHandleTeardownSource('src/server/x.ts', src).map(h => h.rule)
    for (const [bind, clear] of [
      ['<any>setInterval(() => {}, 10)', 'h'],
      ['setInterval(() => {}, 10)!', 'h'],
      ['setInterval(() => {}, 10)', '<any>h'],
      ['setInterval(() => {}, 10)', 'h!'],
    ])
      assert.deepEqual(
        rules(`const h = ${bind}\nclearInterval(${clear})\n`),
        [],
        `${bind} / ${clear}`,
      )
    assert.deepEqual(rules('const h = setInterval(() => {}, 10)\nclearInterval(other)\n'), [
      'HT-TIMER',
    ])
  })

  test('check-audit-code-regex: RegExp constructor callee behind `!` / `<T>`', async () => {
    const { runAuditCodeRegexCheck } = await import('../scripts/check-audit-code-regex.ts')
    const files = {
      'scripts/audit-code-regex-baseline.json': JSON.stringify({ version: 1, files: {} }),
      'src/server/discovery/audit/a.ts': 'export const a = new RegExp!("x")\n',
      'src/server/discovery/audit/b.ts': 'export const b = new (<any>RegExp)("x")\n',
    }
    withTree(files, root => {
      assert.deepEqual(
        runAuditCodeRegexCheck(root).violations.map(v => `${v.file}:${v.line}`),
        ['src/server/discovery/audit/a.ts:1', 'src/server/discovery/audit/b.ts:1'],
      )
    })
  })

  test('check-kernel-obligation-ir: view reading behind `!`; a `<T>` cast stays a cast', async () => {
    const { findObligationSites } = await import('../scripts/check-kernel-obligation-ir.ts')
    const tokens = new Set(['ObligationProof'])
    const rules = (src: string) => findObligationSites('k.ts', src, tokens).map(s => s.rule)
    assert.deepEqual(rules("if (view.order!(a, b) === 'before') f()"), ['viewBypass'])
    assert.deepEqual(rules("if ((view.order satisfies Fn)!(a, b) === 'before') f()"), [
      'viewBypass',
    ])
    // Peeling stops at `as` / `<T>` by design: a proof-token cast is its own `brandCast` finding.
    assert.deepEqual(rules('const p = <ObligationProof>raw!'), ['brandCast'])
  })

  test('check-direct-db-writes: db / raw-SQL receiver behind `!` / `<T>`', async () => {
    const { scanDirectDbWrites } = await import('../scripts/check-direct-db-writes.ts')
    const { EMPTY_MOVE_LEDGER } = await import('../scripts/lib/path-aliases.ts')
    const src = [
      'export function f(x: any, client: any) {',
      '  ;(x.db)!.insert(t)',
      '  ;(<any>x.db).insert(t)',
      "  ;(<any>client).prepare('DELETE FROM relay')",
      '}',
    ].join('\n')
    withTree({ 'src/server/x.ts': src }, root => {
      const scan = scanDirectDbWrites(root, {
        moveLedger: EMPTY_MOVE_LEDGER,
        drizzleBaseline: {},
        rawSqlWriteBaseline: {},
        dynamicSqlBaseline: {},
      })
      assert.deepEqual(
        scan.directDbWriteHits.map(h => h.method),
        ['db.insert', 'db.insert'],
      )
      assert.deepEqual(
        scan.rawSqlWriteHits.map(h => h.method),
        ['client.prepare'],
      )
    })
  })

  test('check-test-live-state: live-state path behind `!` / `<T>`', async () => {
    const { findLiveStateHits } = await import('../scripts/check-test-live-state.mts')
    const header = [
      "import { readFileSync } from 'node:fs'",
      "import { join } from 'node:path'",
      "const REPO_ROOT = join(import.meta.dirname, '..')",
    ].join('\n')
    for (const path of [
      "<string>join(REPO_ROOT, 'tests/QUARANTINE.json')",
      "join(REPO_ROOT, 'tests/QUARANTINE.json')!",
    ]) {
      const hits = findLiveStateHits(`${header}\nreadFileSync(${path})\n`, 'tests/a.test.ts')
      assert.deepEqual(
        hits.map(h => `${h.call}:${h.target}`),
        ['readFileSync:tests/QUARANTINE.json'],
        path,
      )
    }
  })

  test('check-sdk-surface-allowlist: frozen kovoApi literal behind `!` / `<T>` stays enumerable', async () => {
    const { kovoApiKeysOf } = await import('../scripts/check-sdk-surface-allowlist.ts')
    for (const init of [
      'Object.freeze({ round: 1 })!',
      '<any>Object.freeze({ round: 1 })',
      'Object.freeze(<any>{ round: 1 })',
    ]) {
      const unresolved: string[] = []
      const sf = ts.createSourceFile(
        '/h.ts',
        `const kovoApi = ${init}\n`,
        ts.ScriptTarget.Latest,
        true,
      )
      assert.deepEqual([...kovoApiKeysOf(sf, () => null, unresolved)], ['round'], init)
      assert.deepEqual(unresolved, [], init)
    }
  })

  test('check-adt-boundary-bans: case-sensitive header index behind `!` / `<T>`', async () => {
    const { main } = await import('../scripts/check-adt-boundary-bans.mts')
    const { runCliInProcess } = await import('./helpers/run-cli-in-process.ts')
    const checker = [
      'export const fixtureChecker = true',
      '',
      '/* ADT boundary bans baseline',
      JSON.stringify({ version: 1, files: {} }),
      '*/',
      '',
    ].join('\n')
    for (const read of [
      '(<any>headers)[x.toLowerCase()]',
      'headers[(<any>x.toLowerCase)()]',
      'headers[x.toLowerCase!()]',
    ]) {
      const src = `export const a = (headers: Record<string, string>, x: string) => ${read}\n`
      const root = mkdtempSync(join(tmpdir(), 'ts-unwrap-'))
      try {
        mkdirSync(join(root, 'scripts'), { recursive: true })
        mkdirSync(join(root, 'src/server/discovery'), { recursive: true })
        writeFileSync(join(root, 'scripts/check-adt-boundary-bans.mts'), checker)
        writeFileSync(join(root, 'src/server/discovery/new-headers.ts'), src)
        const result = await runCliInProcess(main, ['--root', root])
        assert.equal(result.status, 1, `${read}: ${result.stderr}`)
        assert.ok(result.stderr.includes('[case-sensitive-header-index]'), read)
      } finally {
        rmSync(root, { recursive: true, force: true })
      }
    }
  })

  test('check-security-optional: fail-open early return behind `!` / `<T>`', async () => {
    const { scanSecurityOptional } = await import('../scripts/check-security-optional.ts')
    const { EMPTY_MOVE_LEDGER } = await import('../scripts/lib/path-aliases.ts')
    for (const cond of ['(!scopePolicy)!', '<boolean>!scopePolicy']) {
      const src = [
        'export function admit(scopePolicy: string | null): boolean {',
        `  if (${cond}) return true`,
        '  return false',
        '}',
      ].join('\n')
      withTree({ 'src/server/x.ts': src }, root => {
        const scan = scanSecurityOptional(root, {
          skipEntryCoverage: true,
          moveLedger: EMPTY_MOVE_LEDGER,
        })
        assert.deepEqual(
          scan.zeroToleranceHits.map(h => h.kind),
          ['fail_open_early_return'],
          cond,
        )
      })
    }
  })

  test('brand-cast-ast: bare-cast minter whose cast sits behind `!`', async () => {
    const { scanSourceFile } = await import('../scripts/lib/brand-cast-ast.ts')
    const { loadScanContext } = await import('../scripts/check-brand-casts.ts')
    const ctx = loadScanContext(ROOT, { version: 1, escapeCasts: {}, legacyRedeclarations: [] })
    const rel = 'src/server/core/ids/custody-ids.ts'
    for (const body of ['return (raw as RunId)!', 'return (<RunId>raw)!']) {
      const src = [
        "import type { RunId } from '../../../shared/brands.ts'",
        'export function parseRunId(raw: string): RunId {',
        `  ${body}`,
        '}',
      ].join('\n')
      const sf = ts.createSourceFile(rel, src, ts.ScriptTarget.Latest, true)
      assert.deepEqual(
        scanSourceFile(rel, sf, ctx).violations.map(v => v.vector),
        ['bare-cast-minter'],
        body,
      )
    }
  })

  test('check-status-literals: status operand behind `!` / `<T>`', async () => {
    const { scanStatusLiterals } = await import('../scripts/check-status-literals.ts')
    const src = [
      'const a = step.status! === 404',
      'const b = <any>step.status === 404',
      'switch (<number>status) { case 409: break }',
    ].join('\n')
    assert.deepEqual(
      scanStatusLiterals('x.ts', src).map(h => `${h.line}:${h.rule}`),
      ['1:status-compare', '2:status-compare', '3:status-case'],
    )
  })

  test('check-kernel-identity-primitives: tolerant identity chain through `!` / `<T>`', async () => {
    const { findIdentitySites } = await import('../scripts/check-kernel-identity-primitives.ts')
    for (const cmp of ['(a.tenantId !== b.tenantId)!', '<boolean>(a.tenantId !== b.tenantId)']) {
      const src = `ok = a.tenantId && b.tenantId && ${cmp}`
      assert.deepEqual(
        findIdentitySites('k.ts', src, new Set()).map(s => s.kind),
        ['tolerantIdentity'],
        cmp,
      )
    }
  })

  test('check-no-brittle-test-timeouts: literal timeout and home root behind `!` / `<T>`', async () => {
    const { findBrittleTimeouts, findHostStatePaths } =
      await import('../scripts/check-no-brittle-test-timeouts.mts')
    for (const ms of ['4_500!', '(<number>4_500)']) {
      const src = `spawnSync('node', [], { timeout: ${ms} })`
      assert.deepEqual(
        findBrittleTimeouts('tests/x.test.ts', src).map(v => [v.line, v.callee, v.ms]),
        [[1, 'spawnSync', 4500]],
        ms,
      )
    }
    for (const home of ['homedir()!', '<string>homedir()']) {
      const src = `const a = join(${home}, '.cache', 'kovo', 'x')`
      assert.deepEqual(
        findHostStatePaths('tests/x.test.ts', src).map(v => v.path),
        ['~/.cache/kovo/x'],
        home,
      )
    }
  })

  test('reject-lattice-misuse-totality: producer code constant behind `!` / `<T>` resolves', async () => {
    const { invariant } =
      await import('../scripts/static-invariants/reject-lattice-misuse-totality.mts')
    const { createRepoContext } = await import('../scripts/check-repo-invariants.mts')
    const codes = 'src/server/verify/coding-prove/codes.ts'
    for (const init of ["'unknown_persona'!", "<string>'unknown_persona'"]) {
      const files = { ...invariant.fixtures.clean, [codes]: `export const UNKNOWN = ${init}\n` }
      withTree(files, root => {
        assert.deepEqual(invariant.check(createRepoContext(root)), [], init)
      })
    }
  })

  test('check-plain-object-wire-keys: plain-object accumulator behind `!` / `<T>`', async () => {
    const { scanSource: scanPlainObjects } =
      await import('../scripts/check-plain-object-wire-keys.mts')
    for (const init of ['{}!', '<Record<string, string>>{}']) {
      const src = `export function f(keys: string[]) {\n  const out = ${init}\n  for (const k of keys) out[k] = k in out ? out[k] : k\n  return out\n}\n`
      assert.deepEqual(
        scanPlainObjects('a.ts', src).map(s => `${s.line}:${s.binding}`),
        ['2:out'],
        init,
      )
    }
  })

  test('check-kernel-purity: nondeterministic callee receiver behind `!` / `<T>`', async () => {
    const { scanKernelFilePurity } = await import('../scripts/check-kernel-purity.ts')
    const kernel = new Set(['src/server/k.ts'])
    for (const call of ['Math!.random()', '(<any>Math).random()']) {
      const hits = scanKernelFilePurity(
        'src/server/k.ts',
        `export const r = () => ${call}\n`,
        kernel,
        'verdict-core',
      )
      assert.ok(
        hits.some(
          v => v.category === 'nondeterministic-call' && v.detail.startsWith('Math.random'),
        ),
        call,
      )
    }
  })

  test('kernel-move-ast: module-init effect behind `!` / `<T>` stays an effect', async () => {
    const { isModuleInitEffectStatement } = await import('../scripts/lib/kernel-move-ast.ts')
    const first = (src: string) =>
      ts.createSourceFile('m.ts', src, ts.ScriptTarget.Latest, true).statements[0]!
    for (const init of ["reg('a')!", "<any>reg('a')"])
      assert.equal(isModuleInitEffectStatement(first(`export const A = ${init}`)), true, init)
    for (const init of ["'a'!", "<any>'a'"])
      assert.equal(isModuleInitEffectStatement(first(`export const A = ${init}`)), false, init)
  })

  test('bl-audit-debt: wordlist set behind `!`', async () => {
    const { scanBlHeuristicFiles } = await import('../scripts/lib/bl-audit-debt.mts')
    for (const words of ["['admin', 'owner']!", "<string[]>['admin', 'owner']"]) {
      withTree({ 'core/a.ts': `export const W = new Set(${words})\n` }, root => {
        assert.equal(scanBlHeuristicFiles(root)[0]!.wordlistSets, 1, words)
      })
    }
  })

  test('main-red-lock-delete-guard: red-lock delete behind `!` / `<T>`', async () => {
    const { rawRedLockDeletes } =
      await import('../scripts/static-invariants/main-red-lock-delete-guard.mts')
    for (const arg of ['redLock!', '<string>redLock'])
      assert.equal(rawRedLockDeletes(`fs.rmSync(${arg}, { force: true })`, 'x.ts').length, 1, arg)
  })

  test('check-host-order-window: raw order comparison behind `!` / `<T>`', async () => {
    const { findRawOrderSites } = await import('../scripts/check-host-order-window.ts')
    for (const lhs of ['p.seq!', '(<number>p.seq)']) {
      const src = `export const a = (p: X, q: X) => ${lhs} < q.seq\n`
      assert.ok(
        findRawOrderSites('src/server/kernel/oracles/o.ts', src).some(s =>
          s.detail.includes("raw completion-order comparison '.seq <'"),
        ),
        lhs,
      )
    }
  })

  test('single-read-diet-gate: literal data behind `!` / `<T>` is pure data', async () => {
    const gate = join(ROOT, 'scripts', 'single-read-diet-gate.mjs')
    const { isPureData } = (await import(pathToFileURL(gate).href)) as {
      isPureData: (n: ts.Node) => boolean
    }
    assert.equal(isPureData(initOf('{ a: 1!, b: <number>2, c: [3!] }')), true)
    assert.equal(isPureData(initOf('{ a: f()! }')), false)
  })

  test('test-impact-url-fold: unwrap peels wrappers around and inside `await`', async () => {
    const { unwrap } = await import('../scripts/lib/test-impact-url-fold.mts')
    for (const expr of ['await (<any>x)!', '(await x!)', '<string>(await x)']) {
      // A module file, so top-level `await` is the operator, not an identifier.
      const sf = ts.createSourceFile(
        'm.mts',
        `export const v = ${expr}`,
        ts.ScriptTarget.Latest,
        true,
      )
      const decl = (sf.statements[0] as ts.VariableStatement).declarationList.declarations[0]!
      assert.ok(ts.isIdentifier(unwrap(decl.initializer!)), expr)
    }
  })

  test('check-test-shape: src-text taint flows through `!` / `<T>`', async () => {
    const { analyzeTestFileShape } = await import('../scripts/check-test-shape.ts')
    const src = [
      "import { readFileSync } from 'node:fs'",
      "const text = readFileSync('src/server/a.ts', 'utf8')",
      "assert.ok(text!.includes('x'))",
      "assert.ok((<string>text).includes('y'))",
    ].join('\n')
    assert.deepEqual(
      analyzeTestFileShape(src, 'tests/x.test.ts').sourceTextProbeHits.map(h => h.method),
      ['includes', 'includes'],
    )
  })

  test('no gate under scripts/ keeps a private unwrap (CLI-only gates included)', () => {
    // check-kernel-evidence-firewall (TS7 node model), kernel-review-packet (fixed pin file) and
    // wire-policy-falsifiers (fixed repo paths) have no fixture entry point; the guard proves their wiring.
    assert.deepEqual(runCheck(ROOT), [])
  })
})
