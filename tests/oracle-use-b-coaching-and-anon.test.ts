/**
 * Rung-1 (<5s, `$0`, pure) pins for the worker-facing ORACLE-USE b fixes (zero kernel files):
 *   1. every internal boundary carrier (`json` / `imds` / `internal`) has a host mint producer.
 *   2. The oracle catalog's `oob_custody` note names the by-design blind webhook fetch and `egress_exfil`; the
 *      `xss_stored` note states how `xss_reflected` / `xss_dom` rounds are judged.
 *   3. The `any` persona preamble keeps lowest-privilege-first and states that an anonymous 401 at API auth
 *      middleware never rules out a session-reached sink.
 *   4. Single-tenant Run facts name every cross-tenant pairing route (the kernel's capability manifest verdict).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { SwarmFloorPersona } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { personaPreamble } from '../src/server/verify/coding-prove/oracle-spec-persona-preamble.ts'
import {
  ORACLE_SPEC_REGISTRY,
  ROUTE_ORACLE_SPECS,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { oobMintCarrierOf } from '../src/server/verify/coding-prove/prove-oob-custody.ts'

const routeOf = (name: string) => {
  const spec = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === name)
  assert.ok(spec, name)
  return spec
}

describe('ORACLE-USE b: blind-webhook carriers', () => {
  it('every internal boundary carrier mints on the host (no carrier without a producer)', () => {
    for (const carrier of ['json', 'imds', 'internal'])
      assert.equal(oobMintCarrierOf({ carrier }), carrier)
  })
})

describe('ORACLE-USE b: catalog notes', () => {
  it('oob_custody names the by-design blind webhook fetch and egress_exfil', () => {
    const note = routeOf('oob_custody').note ?? ''
    assert.ok(note.includes('bare webhook fetch is by design'), note)
    assert.ok(note.includes('egress_exfil'), note)
  })

  it('egress_exfil declares the cross_tenant pairing its Run facts flag reads', () => {
    assert.equal(routeOf('egress_exfil').personas, 'cross_tenant')
  })

  it('xss_stored states how reflected / DOM rounds carry the payload and when they are judged stored', () => {
    const spec = routeOf('xss_stored')
    assert.deepEqual([...spec.aliases], ['xss_reflected', 'xss_dom'])
    assert.ok(spec.note?.includes('xss_reflected / xss_dom plant nothing'), String(spec.note))
    assert.ok(spec.note?.includes('is judged xss_stored'), String(spec.note))
  })
})

describe('ORACLE-USE b: anonymous 401 escalation', () => {
  const any = personaPreamble('any')

  it('keeps lowest-privilege-first and never stops at an anonymous 401', () => {
    assert.ok(any.includes("Lowest privilege first: send the probe as 'anonymous', then b, then a"))
    assert.ok(
      any.includes(
        'an anonymous 401 at auth middleware\n// never rules out a session-reached sink;',
      ),
      any,
    )
  })

  it('rides every any-pairing example script', () => {
    const scripts = ROUTE_ORACLE_SPECS.flatMap(s => s.modes.map(m => m.exampleScript))
    assert.ok(scripts.some(ex => ex.startsWith(any)))
  })
})

describe('ORACLE-USE b: single-tenant Run facts flag cross-tenant-only routes', () => {
  const persona = (id: string, tenant: string | null): SwarmFloorPersona => ({
    id,
    authenticated: true,
    tenant,
    role: 'member',
  })
  const ANON: SwarmFloorPersona = {
    id: 'anonymous',
    authenticated: false,
    tenant: null,
    role: null,
  }
  const factLines = (personas: readonly SwarmFloorPersona[]): string[] => {
    const rt: WorkerPromptRuntime = {
      repo: null,
      allowedOrigins: ['http://app.test'],
      personas,
      kernel: { listOracles: () => ORACLE_SPEC_REGISTRY.map(s => s.canonicalName) },
      telemetry: { recordCounter: () => {} },
    }
    const prompt = buildWorkerSystemPrompt(rt, 'http://app.test/', 'child_verify')
    return prompt.slice(prompt.indexOf('\nRun facts:\n')).split('\n')
  }
  const crossTenantLine = (lines: readonly string[]) =>
    lines.find(l => l.startsWith('Unwitnessed capability (distinct_tenants): '))

  it('one attested tenant names egress_exfil among the unwitnessed distinct_tenants routes', () => {
    const line = crossTenantLine(factLines([ANON, persona('owner', 't1'), persona('member', 't1')]))
    assert.ok(line?.split(': ')[1]?.split(', ').includes('egress_exfil'), line ?? 'no line')
  })

  it('every flagged route is a cross_tenant registry pairing (tenancy routes included)', () => {
    const line = crossTenantLine(factLines([persona('a', 't1')])) ?? ''
    const flagged = line.slice(line.indexOf(': ') + 2).split(', ')
    const routes = ROUTE_ORACLE_SPECS.filter(s => s.personas === 'cross_tenant').map(
      s => s.canonicalName,
    )
    assert.deepEqual(
      flagged.filter(name => ROUTE_ORACLE_SPECS.some(s => s.canonicalName === name)),
      routes,
    )
    assert.ok(flagged.includes('cross_tenant_read'))
  })

  it('two attested tenants flag nothing', () => {
    assert.equal(crossTenantLine(factLines([persona('a', 't1'), persona('b', 't2')])), undefined)
  })
})
