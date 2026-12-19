/**
 * Rung-1 (< 5s, $0, no network) proof-script TypeScript erasure + leaf-typed `kovo.d.ts` preflight:
 *   1. a script carrying TypeScript annotations compiles and runs through the one sandbox compile seam
 *      (`compileProveScript`), with script lines unchanged (runtime errors keep their `line`);
 *   2. a literal misuse beside a computed value (`{ json: { name: mc }, csrf: 'never' }`) is refused at its exact
 *      leaf `line:col` in < 15 ms (warm), while the computed leaf itself is never flagged;
 *   3. the `KovoExchangeRole` / `kovo.bind` param catalogs carry every `ORACLE_SPEC_REGISTRY` role and param, so a
 *      registry role tag or top-level param never trips the preflight or the binder, and an uncatalogued role tag
 *      (a kernel-read witness arm) is recorded verbatim, never refused;
 *   4. the `fsSentinel` mint declares the runtime's `snapshot()` / `traversalFrom(baseDir)` members;
 *   5. a literal `followRedirects: true` (explore-only) is refused by the `--prove` preflight, never by explore;
 *   6. a script annotated with the DOM fetch / event types (`Response`, `RequestInit`, `Headers`, `EventListener`) and
 *      using the realm `Headers` global passes both preflights (annotations erased, `Headers` a realm global).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createContext } from 'node:vm'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { CONFIGURE_PARAM_KINDS } from '../src/server/verify/coding-prove/prove-bind-param-kinds.ts'
import {
  compileProveScript,
  scriptLineOf,
} from '../src/server/verify/coding-prove/prove-explore.ts'
import { normalizeConfigureInput } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import {
  lintExploreScriptBeforeRun,
  lintProofScriptBeforeRun,
} from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import {
  roundScriptSourceOf,
  sdkCallShapeFindings,
} from '../src/server/verify/coding-prove/prove-script-scope-lint.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const findings = (script: string) => sdkCallShapeFindings(roundScriptSourceOf(script))

describe('TypeScript annotations are erased at the sandbox compile seam', () => {
  it('an annotated statement body runs and returns its value', async () => {
    const source = [
      'interface Row { id: number }',
      'const rows: Row[] = [{ id: 1 }, { id: 2 }]',
      'const ids = rows.map((r: Row): number => r.id) as number[]',
      'return ids.join(",")',
    ].join('\n')
    const { script } = compileProveScript(source, 'kovo-ts-strip.js', false)
    assert.equal(await script.runInContext(createContext({})), '1,2')
  })

  it('an annotated explore expression compiles as an expression', async () => {
    const out = compileProveScript('(1 as number) + (2 satisfies number)', 'kovo-ts-expr.js', true)
    assert.equal(out.expression, true)
    assert.equal(await out.script.runInContext(createContext({})), 3)
  })

  it('erasure keeps script lines: a runtime throw on line 3 reports line 3', async () => {
    const filename = 'kovo-ts-line.js'
    const source =
      'const a: string = "x"\ntype T = { a: string }\nthrow new Error(a satisfies string)'
    const { script } = compileProveScript(source, filename, false)
    const err = await Promise.resolve(script.runInContext(createContext({ Error }))).catch(e => e)
    assert.equal(scriptLineOf(err, filename), 3)
  })

  it('text that is not erasable TypeScript still fails as a V8 SyntaxError', () => {
    assert.throws(() => compileProveScript('const = 1', 'kovo-ts-bad.js', false), SyntaxError)
  })
})

describe('leaf-typed kovo.d.ts preflight', () => {
  const MISUSE = [
    "const mc = kovo.mint('mutationCanary')",
    "await kovo.diff({ probe: () => kovo.http('alice', '/x', { method: 'POST', json: { name: mc }, csrf: 'never' }) })",
  ].join('\n')

  it('refuses the literal leaf at its exact line:col beside a computed value (15 ms warm perf budget)', () => {
    findings(`console.log('warm', 1)`)
    let best = Number.POSITIVE_INFINITY
    let out: ReturnType<typeof findings> = []
    for (let i = 0; i < 3; i++) {
      const t0 = performance.now()
      out = findings(`${MISUSE}\n// run ${i}`)
      best = Math.min(best, performance.now() - t0)
    }
    assert.equal(out.length, 1, JSON.stringify(out))
    assert.equal(out[0]!.code, 'sandbox_api_misuse')
    assert.deepEqual(
      [out[0]!.line, out[0]!.column],
      [2, MISUSE.split('\n')[1]!.indexOf('csrf') + 1],
    )
    assert.ok(out[0]!.message.includes(`'"never"' is not assignable`), out[0]!.message)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'leaf-preflight-warm',
      ms: best,
      budgetMs: 15,
    })
  })

  it('a TypeScript-annotated script is linted on its erased text (positions unchanged)', () => {
    const out = findings(`const mc: string = kovo.mint('mutationCanary')\n${MISUSE.split('\n')[1]}`)
    assert.deepEqual(
      out.map(f => [f.line, f.column]),
      [[2, MISUSE.split('\n')[1]!.indexOf('csrf') + 1]],
    )
  })

  it('never flags a computed slot, a conditional branch, a reassigned response or a host-read slot', () => {
    for (const script of [
      "const r = kovo.args.role\nkovo.bind({ [r]: await kovo.http('alice', '/x', { method: 'POST', json: { name: 1 } }) })",
      "await kovo.http('alice', '/x', { ...kovo.args.ok ? { csrf: 'omit' } : { csrf: 'auto' }, method: 'POST' })",
      "let r = await kovo.http('alice', '/x')\nr = { text() { return 'x' } }\nr.text()",
      "kovo.bind({ enrollmentWitness: await kovo.http('anonymous', '/profile') })",
    ])
      assert.deepEqual(findings(script), [], script)
  })
})

describe('registry-derived role and param catalogs', () => {
  const registryRoles = new Set<string>()
  const registryParams = new Set<string>()
  for (const spec of ORACLE_SPEC_REGISTRY)
    for (const m of spec.modes) {
      for (const r of [...m.requiredRoles, ...m.optionalRoles]) registryRoles.add(r)
      for (const p of m.requiredParams) registryParams.add(p.name)
    }

  it('every registry role is a KovoExchangeRole tag the preflight accepts', () => {
    assert.ok(registryRoles.size >= 30, `${registryRoles.size} registry roles`)
    for (const role of registryRoles) {
      assert.ok(Object.hasOwn(SDK_SURFACE_SPEC.exchangeRoles, role), role)
      const script = `kovo.bind({ ${role}: await kovo.http('alice', '/x') })`
      assert.deepEqual(findings(script), [], script)
    }
  })

  it('every registry param is a known top-level kovo.bind key the binder normalizes', () => {
    for (const name of registryParams) {
      assert.ok(CONFIGURE_PARAM_KINDS.has(name), name)
      const kind = CONFIGURE_PARAM_KINDS.get(name)
      const value = kind === 'path' ? '/id' : kind === 'object' ? { a: 1 } : 'x'
      assert.deepEqual(findings(`kovo.bind({ ${name}: ${JSON.stringify(value)} })`), [], name)
      assert.ok(normalizeConfigureInput({ [name]: value }).has(name), name)
    }
    assert.deepEqual(
      normalizeConfigureInput({ selfIdentityPath: '/user/id' }).get('selfIdentityPath'),
      ['user', 'id'],
    )
  })
})

describe('fsSentinel mint surface', () => {
  it('declares snapshot() and traversalFrom(baseDir)', () => {
    const script = [
      "const s = kovo.mint('fsSentinel', { webRoot: '/srv/www' })",
      "console.log('rel', s.traversalFrom('/srv/www/uploads'))",
      "console.log('seq', s.snapshot().seq)",
    ].join('\n')
    assert.deepEqual(findings(script), [])
  })
})

describe('proof-round-only contracts run in the --prove preflight', () => {
  const ORACLES = {
    routesOracle: () => true,
    oracleCapabilityStatus: () => ({ available: true as const }),
    tenantCount: 3,
    peerPairTenantCount: 0,
  }
  const lint = (script: string) =>
    lintProofScriptBeforeRun({ oracle: 'tenancy_canary', script }, ORACLES)

  it('a literal followRedirects: true is refused before Round 1 at its line:col', () => {
    const out = lint(
      "await kovo.diff({ probe: () => kovo.http('bob', '/a') })\nawait kovo.http('bob', '/r', { followRedirects: true })",
    )
    assert.equal(out?.diagnostic.code, 'sandbox_api_misuse')
    assert.equal(out?.diagnostic.errorLine, 2)
    assert.ok(
      out?.diagnostic.observed.includes(
        'followRedirects is explore-only (a proof round would throw sandbox_api_misuse) (line 2:32)',
      ),
      out?.diagnostic.observed,
    )
  })

  it('explore keeps followRedirects; computed, false and try-guarded values pass the proof preflight', () => {
    assert.equal(
      lintExploreScriptBeforeRun("await kovo.http('bob', '/r', { followRedirects: true })"),
      null,
    )
    for (const script of [
      "await kovo.http('bob', '/r', { followRedirects: kovo.args.follow })",
      "await kovo.http('bob', '/r', { followRedirects: false })",
      "try { await kovo.http('bob', '/r', { followRedirects: true }) } catch {}",
    ])
      assert.equal(lint(script), null, script)
  })

  it('a DOM-annotated fetch / EventSource script (realm Headers global included) passes both preflights', () => {
    const script = [
      'const owner = kovo.users.owner ?? kovo.users.anon',
      "const init: RequestInit = { method: 'POST', headers: new Headers({ 'content-type': 'application/grpc-web+proto' }),",
      '  body: new Uint8Array([0, 0, 0, 0, 0]) }',
      "const res: Response = await owner.fetch('/rpc', init)",
      "const control: Response = res.clone()",
      "const es = new owner.EventSource('/events')",
      "const fn: EventListener = (ev: Event) => { void (ev as MessageEvent).data }",
      "es.addEventListener('msg', fn)",
      "await kovo.diff({ control: () => owner.fetch('/rpc', init), probe: () => kovo.users.anon.fetch('/rpc', init) })",
      'void [control.bodyUsed, res.body]',
    ].join('\n')
    assert.equal(lintExploreScriptBeforeRun(script), null)
    assert.equal(lint(script), null)
  })
})
