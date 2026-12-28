/**
 * Rung-1 (< 5s, $0, no network) proof-script TypeScript erasure:
 *   1. a script carrying TypeScript annotations compiles and runs through the one sandbox compile seam
 *      (`compileProveScript`), with script lines unchanged (runtime errors keep their `line`);
 *   2. the `KovoExchangeRole` / `kovo.bind` param catalogs carry every `ORACLE_SPEC_REGISTRY` role and param, so a
 *      registry top-level param always normalizes through the binder;
 *   3. a script annotated with the DOM fetch / event types (`Response`, `RequestInit`, `Headers`, `EventListener`) and
 *      using the realm `Headers` global passes the `--prove` preflight (annotations erased before the V8 compile).
 */
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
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
import { lintProofScriptBeforeRun } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'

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

describe('registry-derived role and param catalogs', () => {
  const registryRoles = new Set<string>()
  const registryParams = new Set<string>()
  for (const spec of ORACLE_SPEC_REGISTRY)
    for (const m of spec.modes) {
      for (const r of [...m.requiredRoles, ...m.optionalRoles]) registryRoles.add(r)
      for (const p of m.requiredParams) registryParams.add(p.name)
    }

  it('every registry role is a KovoExchangeRole tag', () => {
    assert.ok(registryRoles.size >= 30, `${registryRoles.size} registry roles`)
    for (const role of registryRoles) {
      assert.ok(Object.hasOwn(SDK_SURFACE_SPEC.exchangeRoles, role), role)
    }
  })

  it('every registry param is a known top-level kovo.bind key the binder normalizes', () => {
    for (const name of registryParams) {
      assert.ok(CONFIGURE_PARAM_KINDS.has(name), name)
      const kind = CONFIGURE_PARAM_KINDS.get(name)
      const value = kind === 'path' ? '/id' : kind === 'object' ? { a: 1 } : 'x'
      assert.ok(normalizeConfigureInput({ [name]: value }).has(name), name)
    }
    assert.deepEqual(
      normalizeConfigureInput({ selfIdentityPath: '/user/id' }).get('selfIdentityPath'),
      ['user', 'id'],
    )
  })
})

describe('the --prove preflight compiles the erased script text', () => {
  const ORACLES = {
    routesOracle: () => true,
    oracleCapabilityStatus: () => ({ available: true as const }),
    tenantCount: 3,
    personas: UNBOUND_PERSONAS,
    peerPairTenantCount: 0,
  }
  const lint = (script: string) =>
    lintProofScriptBeforeRun({ oracle: 'tenancy_canary', script }, ORACLES, undefined)

  it('a DOM-annotated fetch / EventSource script (realm Headers global included) passes the preflight', async () => {
    const script = [
      'const owner = kovo.users.owner ?? kovo.users.anon',
      "const init: RequestInit = { method: 'POST', headers: new Headers({ 'content-type': 'application/grpc-web+proto' }),",
      '  body: new Uint8Array([0, 0, 0, 0, 0]) }',
      "const res: Response = await owner.fetch('/rpc', init)",
      'const control: Response = res.clone()',
      "const es = new owner.EventSource('/events')",
      'const fn: EventListener = (ev: Event) => { void (ev as MessageEvent).data }',
      "es.addEventListener('msg', fn)",
      "await kovo.control(() => owner.fetch('/rpc', init))",
      "await kovo.probe(() => kovo.users.anon.fetch('/rpc', init))",
      'void [control.bodyUsed, res.body]',
    ].join('\n')
    assert.equal(await lint(script), null)
  })
})
