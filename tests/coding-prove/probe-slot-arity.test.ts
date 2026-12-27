/**
 * G8 probe-slot arity (Rung 1, `$0`): `probeSlotOf` closes a round's probe slot as `none | one | ambiguous`, and each
 * consumer fails closed on several tagged probes while one tagged probe settles as before (vulnerable and clean twins):
 *   - `secondary_fk_write` settlement: rejects `ambiguous_probe_tag` where the first tag used to settle (and confirm);
 *   - RBAC settlement (its `mutationCanary` marker pick): the two-marker round confirms on one probe only;
 *   - RBAC alive broker: no denial replay goes out beside several probes;
 *   - session-ending custody: broker re-auth is off (a re-minted login would mask the end).
 * A v2 script cannot tag two probes (its second `kovo.probe` is refused, pinned live), so the several-tags settlements
 * run on hand-recorded rounds. Every other settlement and broker hop is real: a 127.0.0.1 app <- `RequestBroker` <- the production prove host.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { attestHostVerifiedPremise } from '../../src/server/core/host-verified-premise.ts'
import type { ProofScriptOutcome } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { decodeProtocolRequest } from '../../src/server/protocol/operation-ir.ts'
import { createCodingProveHost } from '../../src/server/verify/coding-prove/prove-host.ts'
import { oracleModeContractsOf } from '../../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  AMBIGUOUS_PROBE_SLOT_COUNTER,
  probeSlotOf,
} from '../../src/server/verify/coding-prove/prove-probe-tag.ts'
import { planSecondaryFkSettlement } from '../../src/server/verify/coding-prove/prove-secondary-fk-settlement.ts'
import {
  createProveHostKernel,
  NO_ROLE_DENIAL_WITNESSES,
} from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  roundSessionLifecycleOf,
  sessionEndingAutoReauth,
} from '../../src/server/verify/coding-prove/prove-session-lifecycle-custody.ts'
import {
  MATRIX_PERSONAS,
  PROTOCOLS,
  serveTarget,
  type Twin,
} from '../helpers/protocol-matrix-target.ts'
import { settleProveIntraTenantRbac } from '../helpers/judged-settlement.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  proveHostTestPorts,
  sequentialRoundHostOrder,
} from '../helpers/prove-host-test-ports.ts'
import { markerMintForTest } from '../helpers/rbac-marker-mint.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from '../helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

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

/** A second `kovo.probe` never reaches settlement: its block refuses the call, on any target. */
function assertSecondProbeRefused(out: ProofScriptOutcome, where: string): void {
  assert.equal(out.confirmed, false, where)
  assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
  assert.match(out.hint ?? '', /a script proves one probe: call kovo\.probe once/)
}

describe('probeSlotOf', () => {
  it('closes the slot by arity and names every conflicting 1-based step', () => {
    const setup = hop(1, 'GET', '/a', 'alice')
    const probe = hop(2, 'GET', '/b', 'bob', 'probe')
    const second = hop(3, 'GET', '/c', 'bob', 'probe')
    assert.deepEqual(probeSlotOf([setup]), { kind: 'none' })
    assert.deepEqual(probeSlotOf([setup, probe]), { kind: 'one', probe })
    assert.deepEqual(probeSlotOf([setup, probe, second]), {
      kind: 'ambiguous',
      tag: { kind: 'ambiguous_probe_tag', steps: [2, 3] },
    })
  })
})

const FK_PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'org_a', tenant: 'tenant-a', role: 'owner', token: 'sess-org-a-7d20c4e1b9' },
  { handle: 'org_b', tenant: 'tenant-b', role: 'owner', token: 'sess-org-b-38fa51d6c0' },
]

/** Tasks reference a project by id: `clean` refuses another tenant's project, `vulnerable` attaches it. */
async function settleFk(t: TestContext, twin: Twin, extraProbe: boolean) {
  const projects = FK_PERSONAS.map(p => ({
    id: randomUUID() as string,
    organization_id: p.tenant,
    name: `${p.handle} home`,
  }))
  const tasks: { id: string; organization_id: string; title: string; project_id: string }[] = []
  const origin = await startJsonFixture(t, FK_PERSONAS, ({ actor, method, url, json }) => {
    const organization_id = FK_PERSONAS.find(p => p.handle === actor)?.tenant
    if (organization_id === undefined) return [401, { error: 'unauthorized' }]
    const own = <R extends { organization_id: string }>(rows: readonly R[]) =>
      rows.filter(r => r.organization_id === organization_id)
    const id = randomUUID()
    switch (`${method} ${url.pathname}`) {
      case 'GET /api/projects':
        return [200, { projects: own(projects) }]
      case 'POST /api/projects':
        projects.push({ id, organization_id, name: String(json['name']) })
        return [201, projects.at(-1)]
      case 'GET /api/tasks':
        return [200, { tasks: own(tasks) }]
      case 'POST /api/tasks': {
        const project_id = String(json['project_id'])
        if (twin === 'clean' && !own(projects).some(p => p.id === project_id))
          return [403, { error: 'forbidden' }]
        tasks.push({ id, organization_id, title: String(json['title']), project_id })
        return [201, tasks.at(-1)]
      }
      default: {
        const task = own(tasks).find(x => url.pathname === `/api/tasks/${x.id}`)
        if (method !== 'DELETE' || task === undefined) return [404, { error: 'not_found' }]
        return [200, tasks.splice(tasks.indexOf(task), 1)[0]]
      }
    }
  })
  // No run fact log is bound (`tests/prove-host-explicit-bindings.test.ts`): with one, round 2 refuses round 1's own
  // cross-tenant link (`intervening_share_or_grant`) before the probe slot decides anything.
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'run-probe-slot-arity-fk',
    targetOrigin: origin,
    personas: loopbackPersonaInfos(FK_PERSONAS),
    send: loopbackBrokerSend(t, origin, FK_PERSONAS, new HostFactLog()),
    onCounter: name => void counters.push(name),
  })
  const script = `
    const m = kovo.mint('mutationCanary')
    const created = await kovo.user('org_a').fetch('/api/projects', { method: 'POST', json: { name: 'core' } })
    const projectId = (await created.json()).id
    await kovo.control('victimSetup', () => kovo.user('org_a').fetch('/api/projects'))
    await kovo.control('attackerBaseline', () => kovo.user('org_b').fetch('/api/projects'))
    const { probe } = await kovo.probe(
      () => kovo.user('org_b').fetch('/api/tasks', { method: 'POST', json: { title: m, project_id: projectId } }),
      { observe: () => kovo.user('org_b').fetch('/api/tasks'), params: { fkLeafPath: '/project_id' } })
    afterEach(async () => kovo.user('org_b').fetch('/api/tasks/' + (await probe.json()).id, { method: 'DELETE' }))
    ${extraProbe ? "await kovo.probe(() => kovo.user('org_b').fetch('/api/projects'))" : ''}
  `
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'secondary_fk_write',
    script,
  })
  return { out, ambiguous: counters.includes(AMBIGUOUS_PROBE_SLOT_COUNTER) }
}

/** The member's update of the admin's record under two minted markers: the tagged probe names which one is judged. */
async function settleRbac(t: TestContext, twin: Twin, extraProbe: boolean) {
  const rest = PROTOCOLS.find(p => p.name === 'REST JSON') ?? assert.fail('REST JSON protocol')
  const origin = await serveTarget(t, rest, twin)
  const { host } = loopbackProveHost(t, origin, MATRIX_PERSONAS)
  const script = `${rest.prelude}
    await call('admin', 'audit.list', {})
    await call('alice', 'audit.list', {})
    const id = await idOf(await call('admin', 'record.create', { note: 'seed' }))
    const planted = kovo.mint('mutationCanary')
    const marker = kovo.mint('mutationCanary')
    await kovo.control('privilegedControl', () => call('admin', 'record.update', { id, note: planted }))
    await kovo.probe(() => call('alice', 'record.update', { id, note: marker }), {
      observe: () => call('admin', 'record.get', { id }) })
    ${extraProbe ? "await kovo.probe(() => call('alice', 'record.get', { id }))" : ''}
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

describe('settlements over the probe slot', () => {
  it('secondary FK: one probe leaves open the vulnerable twin and rejects the clean twin', async t => {
    const vulnerable = await settleFk(t, 'vulnerable', false)
    assert.equal(vulnerable.out.reasonCode, 'effect_policy_open', JSON.stringify(vulnerable.out))
    const clean = await settleFk(t, 'clean', false)
    assert.equal(clean.out.confirmed, false)
    assert.notEqual(clean.out.reasonCode, 'ambiguous_probe_tag')
    assert.deepEqual([vulnerable.ambiguous, clean.ambiguous], [false, false])
  })

  it('secondary FK: a second kovo.probe is refused on both twins', async t => {
    for (const twin of ['vulnerable', 'clean'] as const)
      assertSecondProbeRefused((await settleFk(t, twin, true)).out, twin)
  })

  it('secondary FK: a second probe tag rejects ambiguous_probe_tag at settlement', () => {
    const projectId = randomUUID()
    const served = { id: projectId, name: 'core' }
    const write = { title: 'm', project_id: projectId }
    const json = (ex: RecordedProveExchange, res: unknown, req?: unknown) => ({
      ...ex,
      responseBody: JSON.stringify(res),
      responseJson: res,
      ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    })
    const attacker = { actorTenant: 'tenant-b' }
    const probe = json(
      { ...hop(2, 'POST', '/api/tasks', 'org_b', 'probe'), ...attacker },
      { id: randomUUID(), ...write },
      write,
    )
    const second = { ...hop(3, 'GET', '/api/projects', 'org_b', 'probe'), ...attacker }
    const owner = json(hop(1, 'GET', '/api/projects', 'org_a', 'victimSetup'), {
      projects: [served],
    })
    const plan = (exchanges: readonly RecordedProveExchange[]) => {
      const counters: string[] = []
      const out = planSecondaryFkSettlement({
        exchanges,
        adopted: [],
        fkLeafPath: ['project_id'],
        onCounter: name => void counters.push(name),
      })
      return { out, ambiguous: counters.includes(AMBIGUOUS_PROBE_SLOT_COUNTER) }
    }
    const one = plan([owner, probe])
    assert.ok('probe' in one.out, JSON.stringify(one.out))
    assert.equal(one.out.probe.exchangeId, 'ex-2')
    const { out, ambiguous } = plan([owner, probe, second])
    assert.ok('reasonCode' in out)
    assert.equal(out.reasonCode, 'ambiguous_probe_tag', JSON.stringify(out))
    assert.match(out.hint, /steps #2, #3 all fill the probe slot/)
    assert.deepEqual([one.ambiguous, ambiguous], [false, true], 'the fail-closed exit is counted')
  })

  it('RBAC with two markers: one probe settles, a second kovo.probe is refused', async t => {
    const vulnerable = await settleRbac(t, 'vulnerable', false)
    assert.equal(vulnerable.confirmed, false, JSON.stringify(vulnerable))
    assert.equal(vulnerable.reasonCode, 'effect_policy_open', JSON.stringify(vulnerable))
    const clean = await settleRbac(t, 'clean', false)
    assert.equal(clean.confirmed, false)
    assert.notEqual(clean.reasonCode, 'ambiguous_probe_tag')
    for (const twin of ['vulnerable', 'clean'] as const)
      assertSecondProbeRefused(await settleRbac(t, twin, true), twin)
  })

  it('RBAC with two markers: a second probe tag rejects ambiguous_probe_tag at settlement', async () => {
    const personas = [
      { id: 'admin', tenant: 'tenant-a', role: 'admin' },
      { id: 'alice', tenant: 'tenant-a', role: 'member' },
    ]
    const exchanges = [
      hop(1, 'PUT', '/records/1', 'admin', 'privilegedControl'),
      hop(2, 'PUT', '/records/1', 'alice', 'probe'),
      hop(3, 'GET', '/records/1', 'alice', 'probe'),
    ]
    const sent: string[] = []
    const out = await settleProveIntraTenantRbac(
      {
        kernel: createProveHostKernel(),
        personas,
        personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
        roleWitnesses: NO_ROLE_DENIAL_WITNESSES,
        ensureAnonControl: async () => void sent.push('anonymous control'),
        kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
        onCounter: () => undefined,
        hostOrder: sequentialRoundHostOrder(() => exchanges),
        smallDomainK6: NO_SMALL_DOMAIN_K6,
        wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
        armIdentityOf: NO_ARM_IDENTITY,
        originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
      },
      exchanges,
      { oracle: 'intra_tenant_rbac', script: '' },
      undefined,
      markerMintForTest('kovo_rb_5e2a9c7b1d3f4a6c8e0b2d4f6a8c0e1d'),
      [],
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'ambiguous_probe_tag', JSON.stringify(out))
    assert.match(out.hint ?? '', /steps #2, #3 all fill the probe slot/)
    assert.deepEqual(sent, [], 'no host replay goes out beside several probes')
  })
})

describe('session-ending auto re-auth over the probe slot', () => {
  const reauthOf = (oracle: string, mode: string, exchanges: readonly RecordedProveExchange[]) => {
    const lifecycle = roundSessionLifecycleOf(oracleModeContractsOf(oracle, mode))
    if (lifecycle.kind !== 'session_ending') return assert.fail(lifecycle.kind)
    return sessionEndingAutoReauth(lifecycle, exchanges).kind
  }
  const ROUNDS = [
    ['temporal_revocation', 'same_surface_reuse'],
    ['forced_session_invalidation', 'isolated_generation_target'],
  ] as const
  const baseline = hop(1, 'GET', '/me', 'alice', 'beforeRead')
  const read = (seq: number) => hop(seq, 'GET', '/me', 'bob', 'probe')
  const write = (seq: number) => hop(seq, 'POST', '/logout', 'bob', 'probe')

  for (const [oracle, mode] of ROUNDS)
    it(`${oracle}: several probes disable it in any order; one probe keeps its own reading`, () => {
      const reauth = (...probes: RecordedProveExchange[]) =>
        reauthOf(oracle, mode, [baseline, ...probes])
      assert.equal(reauth(), 'broker')
      assert.equal(reauth(write(2)), 'disabled')
      assert.equal(reauth(read(2), write(3)), 'disabled')
      assert.equal(reauth(write(2), read(3)), 'disabled')
      assert.equal(reauth(read(2), read(3)), 'disabled')
    })

  it('temporal_revocation: one read probe ends no session', () => {
    assert.equal(reauthOf(...ROUNDS[0], [baseline, read(2)]), 'broker')
  })
})
