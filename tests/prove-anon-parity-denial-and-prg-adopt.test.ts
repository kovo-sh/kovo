/**
 * Rung-1 (<5s, `$0`) guards for two prove-host settlement fixes (rejection-only / binding-only; the untouched kernel
 * still judges every anchor and probe):
 *   a) `intra_tenant_rbac`: a probe answered exactly like the anonymous control of its own operation (same 3xx +
 *      resolved `Location`, or the same 404) has NO host raw-status short-circuit: the kernel's reject is the verdict,
 *      it never confirms, and an unserved probe records no premise gap facts / intent-review cell (no observed allow);
 *   b) PRG (302 / 303) owner creates: `adoptRecordedValue` reads the created id from the same-origin `Location`, the adopted
 *      binding re-anchors on an echoing owner read tagged `victimSetup`, and a seed-canary PRG setup whose only echoing
 *      readback could not bind names that readback and why.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  adoptRecordedValue,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import { createdLocationDocument } from '../src/server/verify/coding-prove/prove-redirect-create.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { adoptedOwnerBinding } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  boundRoleWitnessTestPort,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://o'
const PORTS = {
  maskMinted: (t: string) => t,
  carriesMint: () => false,
  onCounter: () => {},
}
const PERSONAS = [
  { id: 'lead', tenant: 'tenant-a', role: 'owner' },
  { id: 'reader', tenant: 'tenant-a', role: 'viewer' },
  { id: 'org_a', tenant: 'tenant-a', role: 'admin' },
  { id: 'org_b', tenant: 'tenant-b', role: 'admin' },
]

const ex = (
  over: Partial<RecordedProveExchange> & { exchangeId: string },
): RecordedProveExchange => {
  const path = over.path ?? '/settings/7'
  const persona = over.actorPersona ?? 'lead'
  const info = PERSONAS.find(p => p.id === persona)
  return {
    seq: 1,
    origin: ORIGIN,
    method: 'POST',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: persona === 'anonymous' ? null : (info?.tenant ?? null),
    actorRole: info?.role ?? null,
    credentialFingerprint: persona === 'anonymous' ? null : `fp-${persona}`,
    usedHandles: [],
    ...over,
  }
}

async function settleRbac(
  exchanges: RecordedProveExchange[],
  guard: { cli: string; script: string } | null = null,
) {
  const calls = { kernel: 0, counters: [] as string[] }
  const real = createKernel()
  const kernel = {
    ...real,
    evaluateIntraTenantRbac: (i: Parameters<typeof real.evaluateIntraTenantRbac>[0]) => {
      calls.kernel += 1
      return real.evaluateIntraTenantRbac(i)
    },
  }
  const out = await settleProveIntraTenantRbac(
    {
      kernel,
      personas: PERSONAS,
      personaInfoOf: p => PERSONAS.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: boundRoleWitnessTestPort(() => []),
      ensureAnonControl: async () => undefined,
      scriptGuardAnchor: guard ? { anchor: guard.script, scope: 'target' } : null,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
      onCounter: name => calls.counters.push(name),
      hostOrder: () => ({ sentOrder: null, doneOrder: null }),
      factLogSeqOf: () => null,
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    exchanges,
    {
      oracle: 'intra_tenant_rbac',
      script: '',
      ...(guard ? { guardAnchor: { anchor: guard.cli, scope: 'target' as const } } : {}),
    },
    undefined,
    undefined,
    [],
  )
  return { out, calls }
}

describe('a) intra_tenant_rbac: a probe answered like the anonymous control settles through the kernel', () => {
  const owner = ex({ exchangeId: 'c', seq: 1, status: 200, responseBody: '{"id":7}' })
  const bounce = (id: string, persona: string, seq: number, location: string, roleTag?: string) =>
    ex({
      exchangeId: id,
      actorPersona: persona,
      seq,
      status: 302,
      responseHeaders: { Location: location },
      ...(roleTag ? { roleTag } : {}),
    })
  const anonLike: readonly (readonly [string, RecordedProveExchange[]])[] = [
    [
      'same 302 + same resolved Location as anon',
      [
        owner,
        bounce('p', 'reader', 2, '/login', 'probe'),
        bounce('a', 'anonymous', 3, `${ORIGIN}/login`),
      ],
    ],
    [
      'same 404 as the anon control',
      [
        owner,
        ex({ exchangeId: 'p', actorPersona: 'reader', seq: 2, status: 404, roleTag: 'probe' }),
        ex({ exchangeId: 'a', actorPersona: 'anonymous', seq: 3, status: 404 }),
      ],
    ],
  ]

  for (const [name, round] of anonLike) {
    test(`${name} -> the kernel judges it, never confirms, no observed-allow facts (0 FP)`, async () => {
      const { out, calls } = await settleRbac(round)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.notEqual(out.failedStage, 'probe_denied_by_target', JSON.stringify(out))
      assert.equal(calls.kernel, 1)
      assert.equal(out.facts, undefined, JSON.stringify(out.facts))
      assert.equal(out.intentReview, undefined)
      assert.match(
        out.hint ?? '',
        / probe_outcome=\w+ probe=POST \/settings\/:id status=(302|404) /,
      )
      assert.ok(
        calls.counters.includes('coding_prove.rbac.probe_not_served'),
        calls.counters.join('\n'),
      )
      assert.ok(!calls.counters.includes('coding_prove.rbac.probe_matches_anon_denial'))
    })
  }

  test('two differing advisory guard anchors never abort: the kernel judges the round (0 FP)', async () => {
    const [, round] = anonLike[0]!
    const { out, calls } = await settleRbac(round, { cli: 'src/a.ts:1', script: 'src/b.ts:2' })
    assert.equal(out.confirmed, false)
    assert.equal(calls.kernel, 1)
  })
})

describe('b) PRG owner creates: Location adoption and echoing-read setups', () => {
  const create = ex({
    exchangeId: 'create',
    actorPersona: 'org_a',
    seq: 1,
    path: '/projects',
    status: 303,
    responseHeaders: { Location: '/projects/p-41?tab=main&ref=r-9' },
    headerCustody: { locationCount: 1, headerTruncated: false },
  })

  test('createdLocationDocument: same-origin PRG (never a login sink, cross-origin hop, 301 or a JSON-less 2xx)', () => {
    assert.deepEqual(createdLocationDocument(create), {
      location: { path: ['projects', 'p-41'], query: { tab: 'main', ref: 'r-9' } },
    })
    const variants: Array<Partial<RecordedProveExchange>> = [
      { status: 302, responseHeaders: { location: '/login?next=/projects' } },
      { status: 302, responseHeaders: { location: 'http://elsewhere/projects/p-41' } },
      { status: 301, responseHeaders: { location: '/projects/p-41' } },
      { status: 204, responseHeaders: { location: '/projects/p-41' } },
      { status: 303, responseHeaders: {} },
    ]
    for (const v of variants)
      assert.equal(createdLocationDocument({ ...create, ...v }), null, JSON.stringify(v))
    // A header block no wire reader attested (a repeated Location the parser deduped) names nothing.
    const { headerCustody: _attested, ...unattested } = create
    assert.equal(createdLocationDocument(unattested), null)
  })

  test('adoptRecordedValue reads the Location; a body pointer on a PRG source names the Location pointers', () => {
    const bindings = newProveRoundBindings()
    const adopt = (pointer: string) =>
      adoptRecordedValue(bindings, [create], 'create', pointer, undefined, PORTS)
    assert.equal(adopt('/location/path/1'), 'p-41')
    assert.equal(adopt('location.query.ref'), 'r-9')
    assert.deepEqual(bindings.adopted, [
      { value: 'p-41', exchangeId: 'create', pointer: '/location/path/1' },
      { value: 'r-9', exchangeId: 'create', pointer: 'location.query.ref' },
    ])
    assert.throws(
      () => adopt('/id'),
      /Location of HTTP 303: adopt from its Location via '\/location\/path\/<i>' over 2 segment/,
    )
    const login = { ...create, status: 302, responseHeaders: { location: '/login' } }
    assert.throws(
      () => adoptRecordedValue(bindings, [login], 'create', '/location/path/0', undefined, PORTS),
      /answered HTTP 302, not 2xx/,
    )
  })

  test('a PRG-adopted id binds and re-anchors on the echoing owner read tagged victimSetup', () => {
    const echo = ex({
      exchangeId: 'echo',
      actorPersona: 'org_a',
      seq: 2,
      method: 'GET',
      path: '/projects/p-41',
      roleTag: 'victimSetup',
      responseBody: '{"id":"p-41","name":"x"}',
    })
    const probe = ex({
      exchangeId: 'probe',
      actorPersona: 'org_b',
      seq: 3,
      method: 'GET',
      path: '/projects/p-41',
      roleTag: 'probe',
    })
    const adopted = [{ value: 'p-41', exchangeId: 'create' }]
    const bound = adoptedOwnerBinding([create, echo, probe], adopted)
    assert.equal(bound?.canary, 'p-41')
    assert.equal(bound?.anchor.exchangeId, 'echo')
    assert.equal(bound?.ownerTenant, 'tenant-a')
    // A login-sink 302 never names a created object: nothing binds.
    const login = { ...create, status: 302, responseHeaders: { location: '/login' } }
    assert.equal(adoptedOwnerBinding([login, echo, probe], adopted), null)
  })

  test('a seed-canary PRG setup whose echoing readback could not bind names that readback and why', () => {
    const seed: ProveCanaryMint[] = [{ handle: 'h1', kind: 'victimCanary', plaintext: 'kovo_tc_1' }]
    const setup = { ...create, roleTag: 'victimSetup', usedHandles: ['h1'] }
    const read = (seq: number, over: Partial<RecordedProveExchange> = {}) =>
      ex({
        exchangeId: `r${seq}`,
        actorPersona: 'org_a',
        seq,
        method: 'GET',
        path: '/projects/p-41',
        responseBody: '<h1>kovo_tc_1</h1>',
        ...over,
      })
    const flash = missingOwnerCanaryDiagnostic(seed, [setup, read(2)], 'write')
    assert.equal(flash.reasonCode, 'setup_rejected_non2xx')
    assert.match(
      flash.hint,
      /^org_a setup #1 \[victimSetup\] HTTP 303 \(PRG\) has an echoing owner readback #2 \[-\] HTTP 200 that did not bind the victimCanary: it is the first request on that credential after the redirect/,
    )
    const reflected = missingOwnerCanaryDiagnostic(
      seed,
      [setup, read(2, { pathAndQuery: '/projects/p-41?q=kovo_tc_1' })],
      'write',
    )
    assert.match(reflected.hint, /its own request carries the canary/)
    // No echo at all keeps the pinned redirect line.
    const none = missingOwnerCanaryDiagnostic(seed, [setup], 'write')
    assert.match(
      none.hint,
      /^org_a setup returned HTTP 303 \(PRG\/redirect; followRedirects is disabled/,
    )
  })
})
