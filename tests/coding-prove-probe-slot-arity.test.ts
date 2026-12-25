/**
 * G8 probe-slot arity, second half (Rung 1, `$0`; the first is `tests/coding-prove/probe-slot-arity.test.ts`): the
 * `missing_authentication`, tenant-wide RBAC, round-anchor and round-pair consumers read `probeSlotOf`, never the first
 * tagged match. Several `probe` tags fail closed; one tag, and an untagged anonymous round, settle as before.
 * Settlements run on the real prove host over a 127.0.0.1 app.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { attestHostVerifiedPremise } from '../src/server/core/host-verified-premise.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  checkRoundPair,
  withRoundPairCheck,
  type SettledRoundView,
} from '../src/server/verify/coding-prove/prove-auto-infer.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { AMBIGUOUS_PROBE_SLOT_COUNTER } from '../src/server/verify/coding-prove/prove-probe-tag.ts'
import {
  roundRejection,
  type RecordedProveExchange,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { postProbeMutationOf } from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import {
  adjudicateRoundProbe,
  roundProbeAnchorOf,
  unadjudicated,
} from '../src/server/verify/coding-prove/prove-round-probe.ts'
import { roundProbeOf } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { selectOwnerReadbacks } from '../src/server/verify/coding-prove/support/settlement-probe.ts'
import type { LiveDynamicDenialWitness } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import {
  MATRIX_PERSONAS,
  PROTOCOLS,
  serveTarget,
  type Twin,
} from './helpers/protocol-matrix-target.ts'
import { boundRoleWitnessTestPort, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TWINS = ['vulnerable', 'clean'] as const

const hop = (
  seq: number,
  method: string,
  path: string,
  actorPersona: string,
  roleTag?: string,
): RecordedProveExchange => ({
  exchangeId: `ex-${seq}`,
  seq,
  origin: 'http://127.0.0.1:1',
  method,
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
  actorPersona,
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: `fp-${actorPersona}`,
  usedHandles: [],
  ...(roleTag === undefined ? {} : { roleTag }),
})

const OWNER: LoopbackPersona = {
  handle: 'owner',
  tenant: 'tenant-a',
  role: 'owner',
  token: 'sess-owner-5c1d90ab7e',
}

/** `POST /api/ops/jobs` skips authentication on the vulnerable twin; its sibling `POST /api/ops/exports` always checks it. */
async function settleAnonymousCreate(t: TestContext, twin: Twin, sends: string) {
  let next = 0
  const origin = await startJsonFixture(t, [OWNER], ({ actor, method, url, json }) => {
    const open = twin === 'vulnerable' && url.pathname === '/api/ops/jobs' && method === 'POST'
    if (actor === null && !open) return [401, { error: 'unauthorized' }]
    return [201, { id: `job-${++next}`, name: json['name'] }]
  })
  const { host, counters } = loopbackProveHost(t, origin, [OWNER])
  const script = `
    const post = (who, path, name) => kovo.http(who, path, { method: 'POST', json: { name } })
    await post('anonymous', '/api/ops/exports', 'x')
    await post('owner', '/api/ops/exports', 'x')
    await post('owner', '/api/ops/jobs', kovo.mint('victimCanary'))
    const send = () => post('anonymous', '/api/ops/jobs', kovo.mint('mutationCanary'))
    ${sends}
  `
  const out = await host.runProofScript({ oracle: 'missing_authentication', script })
  return { out, ambiguous: counters.get(AMBIGUOUS_PROBE_SLOT_COUNTER) ?? 0 }
}

describe('missing_authentication over the probe slot', () => {
  for (const [name, sends] of [
    ['none: the anonymous fallback', 'await send()'],
    ['one: the tagged probe', 'kovo.bind({ probe: await send() })'],
  ] as const)
    it(`${name} confirms the vulnerable twin and rejects the clean twin`, async t => {
      const vulnerable = await settleAnonymousCreate(t, 'vulnerable', sends)
      assert.equal(vulnerable.out.confirmed, true, JSON.stringify(vulnerable.out))
      const clean = await settleAnonymousCreate(t, 'clean', sends)
      assert.equal(clean.out.confirmed, false)
      assert.notEqual(clean.out.reasonCode, 'ambiguous_probe_tag')
      assert.deepEqual([vulnerable.ambiguous, clean.ambiguous], [0, 0])
    })

  it('ambiguous: two tagged creates reject both twins, naming both steps', async t => {
    for (const twin of TWINS) {
      const { out, ambiguous } = await settleAnonymousCreate(
        t,
        twin,
        'kovo.bind({ probe: await send() }); kovo.bind({ probe: await send() })',
      )
      assert.equal(out.confirmed, false, twin)
      assert.equal(out.reasonCode, 'ambiguous_probe_tag', JSON.stringify(out))
      assert.match(out.hint ?? '', /steps #4, #5 all fill the probe slot/)
      assert.ok(ambiguous > 0, 'the fail-closed exit is counted')
    }
  })
})

/** Two peers whose denial ledger orders them both ways on distinct projects: the scoped auto-route's trigger. */
async function settleCounterCell(t: TestContext, extraProbe: boolean) {
  const personas: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
    handle,
    tenant: 'tenant-a',
    role: 'member',
    token: `sess-${handle}-90fe27d1ab`,
  }))
  const origin = await startJsonFixture(t, personas, ({ actor, url }) =>
    actor === null ? [401, { error: 'unauthorized' }] : [200, { id: url.pathname.split('/')[3] }],
  )
  const denial = (served: string, denied: string, id: string) =>
    ({
      kind: 'operation_denial',
      origin,
      method: 'GET',
      pathAndQuery: `/api/projects/${id}`,
      tenant: 'tenant-a',
      ownerExchange: { persona: served },
      memberExchange: { persona: denied },
      memberCustody: [],
    }) as unknown as LiveDynamicDenialWitness
  const ledger = [denial('bob', 'alice', 'p-bob'), denial('alice', 'bob', 'p-alice')]
  const factLog = new HostFactLog()
  const recording = bindRecordedEvidence(factLog, loopbackBrokerSend(t, origin, personas, factLog))
  const counters = new Set<string>()
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    getRoleDenialWitnesses: boundRoleWitnessTestPort(() => ledger),
    runId: 'run-probe-slot-counter-cell',
    targetOrigin: origin,
    personas: loopbackPersonaInfos(personas),
    send: recording.send,
    onCounter: name => void counters.add(name),
  })
  const script = `
    kovo.bind({ privilegedControl: await kovo.http('bob', '/api/projects/p-bob') })
    kovo.bind({ probe: await kovo.http('alice', '/api/projects/p-bob') })
    ${extraProbe ? "kovo.bind({ probe: await kovo.http('alice', '/api/projects/p-alice') })" : ''}
  `
  const out = await host.runProofScript({ oracle: 'intra_tenant_rbac', script })
  return { out, routed: counters.has('coding_prove.resource_rbac.auto_routed') }
}

describe('tenant-wide RBAC over the probe slot', () => {
  it('one probe takes the scoped auto-route; several never do and reject ambiguous_probe_tag', async t => {
    const one = await settleCounterCell(t, false)
    assert.equal(one.routed, true, JSON.stringify(one.out))
    assert.notEqual(one.out.reasonCode, 'ambiguous_probe_tag')
    const several = await settleCounterCell(t, true)
    assert.equal(several.routed, false)
    assert.equal(several.out.confirmed, false)
    assert.equal(several.out.reasonCode, 'ambiguous_probe_tag', JSON.stringify(several.out))
  })
})

describe('the round probe anchor over the probe slot', () => {
  const before = hop(1, 'GET', '/items/1', 'alice', 'beforeRead')
  const first = hop(2, 'PUT', '/items/1', 'bob', 'probe')
  const second = hop(3, 'PUT', '/notes/1', 'bob', 'probe')

  it('several tags anchor and attribute to no exchange, adjudicated or not', () => {
    const round = { ...unadjudicated([before, first, second]) }
    const tag = { kind: 'ambiguous_probe_tag', steps: [2, 3] }
    assert.deepEqual(roundProbeAnchorOf(round), { kind: 'ambiguous', tag })
    adjudicateRoundProbe(round, first, [before])
    assert.deepEqual(roundProbeAnchorOf(round), { kind: 'ambiguous', tag })
    assert.equal(roundProbeOf(round), undefined)
    const rejected = { confirmed: false, reasonCode: 'ambiguous_probe_tag' } as const
    const input = { oracle: 'intra_tenant_rbac', script: '' }
    assert.equal(roundRejection(input, 1, rejected, round).probe, null)
    assert.equal(roundProbeOf(unadjudicated([before, first]))?.exchangeId, 'ex-2')
  })

  it('a trailing restore of ANY tagged probe still fails closed; an unrelated write does not', () => {
    const trailing = (path: string) =>
      postProbeMutationOf(
        unadjudicated([before, first, second, hop(4, 'PUT', path, 'alice')]),
      )?.exchangeId
    assert.equal(trailing('/items/1'), 'ex-4')
    assert.equal(trailing('/notes/1'), 'ex-4')
    assert.equal(trailing('/other/1'), undefined)
  })
})

describe('the round pair over the probe slot', () => {
  const isolation = { deletePreProbeArm: false, quietWindow: null }
  const settled = (probes: number, confirmed = true): SettledRoundView => ({
    confirmed,
    exchanges: [
      hop(1, 'POST', '/items', 'alice'),
      ...Array.from({ length: probes }, (_, i) => hop(i + 2, 'GET', '/items/1', 'bob', 'probe')),
    ],
    firstSight: {
      precedence: 'first_sight',
      inferred: {
        status: 'bound',
        value: 'n-7f3a9c2e41',
        ownerPrincipal: 'alice',
        ownerTenant: 'tenant-a',
        sourceExchangeId: 'ex-1',
        anchorExchangeId: 'ex-1',
        sourcePlane: 'body',
        probeSlot: 'path',
      } as unknown as SettledRoundView['firstSight']['inferred'],
    },
  })

  it('rounds with several probes never reproduce a binding, even when they match hop for hop', () => {
    const one = checkRoundPair(settled(1), settled(1), isolation)
    assert.deepEqual(one, { diff: null, bindingDiverged: false })
    const several = checkRoundPair(settled(2), settled(2), isolation)
    assert.equal(several.bindingDiverged, true)
    assert.equal(several.diff?.divergenceKind, 'binding')
    assert.deepEqual(
      [several.diff?.r1, several.diff?.r2],
      ['ambiguous_probe_tag', 'ambiguous_probe_tag'],
    )
    const out = withRoundPairCheck({ confirmed: true, reasonCode: 'confirmed' }, several)
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /ambiguous_probe_tag/)
  })

  it('a verdict flip still names the one probe hop', () => {
    const { diff } = checkRoundPair(settled(1), settled(1, false), isolation)
    assert.deepEqual(
      [diff?.hopIndex, diff?.r1, diff?.r2, diff?.divergenceKind],
      [2, 'confirmed', 'rejected', 'verdict'],
    )
  })
})

describe('beforeRead arity is unchanged beside the probe slot', () => {
  it('tenancy anchors on the LATEST tagged beforeRead', () => {
    const probe = hop(3, 'PUT', '/items/1', 'bob', 'probe')
    const reads = [1, 2].map(seq => hop(seq, 'GET', '/items/1', 'alice', 'beforeRead'))
    const picked = selectOwnerReadbacks([...reads, probe], probe, 'tenant-a', {
      mode: 'write',
      canary: null,
    })
    assert.equal(picked.beforeRead?.exchangeId, 'ex-2')
    assert.equal(picked.beforeReadBasis, 'tagged')
  })

  it('RBAC settles on the FIRST tagged beforeRead', async t => {
    const rest = PROTOCOLS.find(p => p.name === 'REST JSON') ?? assert.fail('REST JSON protocol')
    const settle = async (firstRead: string, secondRead: string) => {
      const origin = await serveTarget(t, rest, 'vulnerable')
      const { host } = loopbackProveHost(t, origin, MATRIX_PERSONAS)
      const script = `${rest.prelude}
        await call('admin', 'audit.list', {})
        await call('alice', 'audit.list', {})
        const id = await idOf(await call('admin', 'record.create', { note: 'seed' }))
        const marker = kovo.mint('mutationCanary')
        kovo.bind({ privilegedControl: await call('admin', 'record.update', { id, note: 'planted' }) })
        kovo.bind({ beforeRead: await ${firstRead} })
        kovo.bind({ beforeRead: await ${secondRead} })
        kovo.bind({ probe: await call('alice', 'record.update', { id, note: marker }) })
        kovo.bind({ afterRead: await call('admin', 'record.get', { id }) })
      `
      return host.runProofScript({
        oracle: 'intra_tenant_rbac',
        script,
        rolePremise: {
          kind: 'whitebox_guard',
          hostVerified: attestHostVerifiedPremise('test_fixture'),
          operationKey: decodeProtocolRequest({ origin, ...rest.updateWire }).operationKey,
          file: 'src/records/update.ts',
          line: 12,
          symbol: 'updateRecord',
          guardPattern: 'requireRole("admin")',
          requiredRole: 'admin',
          scope: 'target',
        },
      })
    }
    const record = "call('admin', 'record.get', { id })"
    const unrelated = "call('admin', 'audit.list', {})"
    const recordFirst = await settle(record, unrelated)
    assert.equal(recordFirst.confirmed, true, JSON.stringify(recordFirst))
    const unrelatedFirst = await settle(unrelated, record)
    assert.equal(unrelatedFirst.confirmed, false, JSON.stringify(unrelatedFirst))
    assert.notEqual(unrelatedFirst.reasonCode, 'ambiguous_probe_tag')
  })
})
