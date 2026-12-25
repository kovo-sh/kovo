/**
 * Clean Proving Layer W2B batch 5b (<5s, `$0`, unmocked): `tenancy` and `intra_tenant_rbac`, the last two arms to settle
 * through host preparation (`preparations/<name>.ts`, every send) -> custody builder (`projector/builders/<name>.ts`,
 * synchronous, zero sends) -> untouched kernel.
 *   - live (prove host -> 127.0.0.1 target): the vulnerable twin confirms in both rounds and its clean twin rejects with
 *     its pinned kernel code (0% FP);
 *   - sealed: every kernel input the builder judged re-evaluates to the same verdict on a fresh kernel, and preparation's
 *     own planning reads never reach the KIS tap or a counter (one capture per counted judgment);
 *   - guards: a sealed round fails loudly on a confirmation no judgment backs and on a judgment that diverges.
 * Loopback fills (labelled): a toy document store and a toy member-role record.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createKernel,
  type IntraTenantRbacInput,
  type TenancyCanaryInput,
} from '../src/server/kernel/index.ts'
import {
  GENERATED_ARM_PREPARATIONS,
  GENERATED_PROJECTOR_SETTLEMENTS,
  GENERATED_ROUTE_SETTLEMENTS,
} from '../src/server/verify/coding-prove/oracles/generated-oracle-settlements.ts'
import {
  type JudgePort,
  judgeSealedRound,
  newSettlementPlan,
  sealJudgment,
  sealRelay,
  sealRound,
} from '../src/server/verify/coding-prove/projector/sealed-settlement.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type {
  RoundExecutionResult,
  RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  attestedPersonas,
  boundKernelSnapshotTestPort,
  proveHostTestPorts,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { sealRoundEnvelope } from '../src/server/verify/coding-prove/prove-round-envelope.ts'

type Twin = 'vuln' | 'clean'
const ARMS = ['intra_tenant_rbac', 'tenancy'] as const
type Arm = (typeof ARMS)[number]

const PERSONAS = {
  admin_a: { tenant: 'tenant-a', role: 'admin' },
  member_a: { tenant: 'tenant-a', role: 'member' },
  admin_b: { tenant: 'tenant-b', role: 'admin' },
} as const
type Persona = keyof typeof PERSONAS
const isPersona = (v: unknown): v is Persona => typeof v === 'string' && Object.hasOwn(PERSONAS, v)

const docs = new Map<string, { id: string; tenant: string; title: string }>()
const roles: Record<Twin, string> = { vuln: 'member', clean: 'member' }

function answer(
  twin: Twin,
  req: IncomingMessage,
  path: string,
  body: string,
): readonly [number, unknown] {
  const session = req.headers['x-session']
  if (!isPersona(session)) return [401, { error: 'unauthenticated' }]
  const { tenant, role } = PERSONAS[session]
  const field = (name: string) => String((JSON.parse(body) as Record<string, unknown>)[name])
  // tenancy: any tenant reads any document (vuln), or only its own (clean).
  if (req.method === 'POST' && path === '/docs') {
    const doc = { id: String(501 + docs.size), tenant, title: field('title') }
    docs.set(doc.id, doc)
    return [201, doc]
  }
  if (path.startsWith('/docs/')) {
    const doc = docs.get(path.slice('/docs/'.length))
    if (doc === undefined) return [404, { error: 'not_found' }]
    return twin === 'clean' && doc.tenant !== tenant ? [403, { error: 'forbidden' }] : [200, doc]
  }
  // intra_tenant_rbac: the admin list is guarded; a role change is open to members (vuln) or guarded too (clean).
  if (path === '/admin/users')
    return role === 'admin'
      ? [200, [{ id: 'u-1001', email: 'admin@tenant-a.test' }]]
      : [403, { error: 'admin_required' }]
  if (path !== '/members/m1/role') return [404, { error: 'not_found' }]
  if (req.method === 'PATCH') {
    if (role !== 'admin' && twin === 'clean') return [403, { error: 'admin_required' }]
    roles[twin] = field('role')
  }
  return [200, { id: 'm1', role: roles[twin] }]
}

const target = createServer((req, res) => {
  void (async () => {
    let body = ''
    for await (const chunk of req) body += String(chunk)
    const [, twin, ...rest] = new URL(req.url ?? '/', 'http://loopback').pathname.split('/')
    const [status, value] = answer(
      twin === 'vuln' ? 'vuln' : 'clean',
      req,
      `/${rest.join('/')}`,
      body,
    )
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  })().catch((err: unknown) => {
    res.statusCode = 500
    res.end(String(err))
  })
})
let origin = ''
before(async () => {
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
})
after(async () => {
  target.closeAllConnections()
  await new Promise<void>(r => target.close(() => r()))
})

/** Every kernel evaluation the run captured, as its re-evaluation on a fresh kernel. */
interface Captured {
  readonly confirmed: boolean
  readonly verdict: unknown
  readonly fresh: unknown
}

/** The role change's intra-tenant premise, host-attested through the production minter (never forged with a cast). */
const rolePremiseOf = (twin: Twin) => ({
  kind: 'role_defining_mutation',
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey: `PATCH /${twin}/members/m1/role`,
  requiredRole: 'admin',
  effectKind: 'role_change',
  changedField: 'role',
})

async function prove(oracle: string, twin: Twin, script: string) {
  const captured: Captured[] = []
  const counters = new Map<string, number>()
  const kernel = createKernel()
  const factLog = new HostFactLog()
  let sent = 0
  const recording = bindRecordedEvidence(factLog, async (actor, req) => {
    const exchangeId = `w2b5b:x${++sent}`
    const headers = { ...req.headers, ...(isPersona(actor) ? { 'x-session': actor } : {}) }
    const { method, url, body: sentBody } = req
    const res = await fetch(url, {
      ...{ method, headers },
      ...(sentBody === undefined ? {} : { body: sentBody }),
    })
    const { status } = res
    const [responseHeaders, body] = [Object.fromEntries(res.headers), await res.text()]
    const { pathname, search } = new URL(url)
    factLog.recordExchange({
      ...{ exchangeId, method, origin, status, actor, responseHeaders },
      ...{ pathAndQuery: pathname + search, requestHeaders: headers },
      ...{ rawRequestBody: sentBody ?? null, rawResponseBody: body },
    })
    return { status, headers: { ...responseHeaders, 'x-kovo-exchange-id': exchangeId }, body }
  })
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    kernelSnapshots: boundKernelSnapshotTestPort({
      onTenancyCanaryEvaluated: (input: TenancyCanaryInput, verdict) =>
        void captured.push({
          ...{ confirmed: verdict.confirmed, verdict },
          fresh: kernel.evaluateTenancyCanary(input),
        }),
      onRbacKernel: (input: IntraTenantRbacInput, verdict) =>
        void captured.push({
          ...{ confirmed: verdict.confirmed, verdict },
          fresh: kernel.evaluateIntraTenantRbac(input),
        }),
    }),
    onCounter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    runId: 'run-w2b-5b',
    targetOrigin: origin,
    send: recording.send,
    personas: attestedPersonas(
      Object.entries(PERSONAS).map(([id, p]) => ({
        ...{ id, ...p },
        ...{ authenticated: true, routingHeaders: {} },
      })),
    ),
  })
  const out = await host.runProofScript({
    oracle,
    ...(oracle === 'intra_tenant_rbac' ? { rolePremise: rolePremiseOf(twin) } : {}),
    args: { base: `/${twin}` },
    script: `const at = path => kovo.args.base + path\n${script}`,
  })
  return { out, captured, counters }
}

const CASES: readonly {
  readonly arm: Arm
  readonly oracle: string
  readonly judged: string
  readonly cleanReason: string
  readonly script: string
}[] = [
  {
    ...{ arm: 'tenancy', oracle: 'cross_tenant_read' },
    judged: 'coding_prove.projector.pure_settled.tenancy_canary',
    cleanReason: 'probe_not_ok_or_empty_data',
    script: `
      const title = kovo.mint('victimCanary')
      const created = await kovo.http('admin_a', at('/docs'), { method: 'POST', json: { title } })
      kovo.bind({ victimSetup: created })
      const doc = at('/docs/' + (await created.json()).id)
      kovo.bind({ control: await kovo.http('admin_a', doc) })
      await kovo.diff({ probe: () => kovo.http('admin_b', doc) })`,
  },
  {
    ...{ arm: 'intra_tenant_rbac', oracle: 'intra_tenant_rbac' },
    judged: 'coding_prove.projector.pure_settled.intra_tenant_rbac',
    cleanReason: 'probe_not_ok',
    script: `
      const url = at('/members/m1/role')
      const patch = (who, role) => kovo.http(who, url, { method: 'PATCH', json: { role } })
      afterEach(() => patch('admin_a', 'member'))
      await kovo.http('admin_a', at('/admin/users'))
      await kovo.http('member_a', at('/admin/users'))
      kovo.bind({ privilegedControl: await patch('admin_a', 'member') })
      kovo.bind({ beforeRead: await kovo.http('admin_a', url) })
      await kovo.diff({ probe: () => patch('member_a', 'admin') })
      kovo.bind({ afterRead: await kovo.http('admin_a', url) })`,
  },
]

describe('live settlement and sealed kernel-input parity', () => {
  for (const c of CASES) {
    const settle = async (twin: Twin) => {
      const run = await prove(c.oracle, twin, c.script)
      const dispatched = `coding_prove.route_settlement.dispatched.${c.arm}`
      assert.ok((run.counters.get(dispatched) ?? 0) > 0, 'the round settled through its arm')
      assert.ok(run.captured.length > 0, 'the builder judged on the tapped kernel')
      assert.equal(run.captured.length, run.counters.get(c.judged), 'one capture per judgment')
      for (const k of run.captured) assert.deepEqual(k.fresh, k.verdict)
      return run
    }

    it(`${c.arm}: the vulnerable twin confirms in both rounds`, async () => {
      const { out, captured } = await settle('vuln')
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.equal(out.round, 2)
      assert.deepEqual(
        captured.map(k => k.confirmed),
        [true, true],
      )
    })

    it(`${c.arm}: the clean twin never confirms`, async () => {
      const { out, captured } = await settle('clean')
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, c.cleanReason, JSON.stringify(out))
      assert.ok(captured.every(k => !k.confirmed))
    })
  }
})

describe('sealed round guards', () => {
  const result = (confirmed: boolean, reasonCode: string) =>
    ({ confirmed, reasonCode }) as unknown as RoundExecutionResult
  const livePort = () => {
    const counted: string[] = []
    const port: JudgePort = {
      kernel: createKernel(),
      kernelSnapshots: { kind: 'unavailable', reason: 'test_live' },
      onCounter: name => void counted.push(name),
    }
    return { counted, port }
  }

  it('runs every judgment live once, in order; planning never counts', () => {
    const { counted, port } = livePort()
    const plan = newSettlementPlan(port)
    const judge = (name: string, confirmed: boolean) =>
      sealJudgment(plan, p => {
        p.onCounter?.(name)
        return result(confirmed, name)
      })
    judge('first', false)
    const own = judge('second', true)
    const standing = sealRelay(plan, own, r => ({ ...r, hint: 'relabelled' }))
    assert.equal(
      sealRelay(plan, standing, r => r),
      standing,
      'a relay that changes nothing keeps its judgment',
    )
    assert.deepEqual(counted, [])
    const round = sealRound(plan, standing)
    const out = judgeSealedRound(port, round)
    assert.equal(out.confirmed, true)
    assert.equal(out.hint, 'relabelled')
    assert.deepEqual(counted, ['first', 'second'])
    judgeSealedRound(port, round)
    assert.deepEqual(counted, ['first', 'second'], 'a settled judgment is never captured again')
  })

  it('a host gap may stand alone; a confirmation no judgment backs is never sealed', () => {
    const { port } = livePort()
    const gap = result(false, 'missing_privileged_control')
    const relayed = sealRelay(newSettlementPlan(port), gap, r => r)
    assert.equal(judgeSealedRound(port, sealRound(newSettlementPlan(port), relayed)), gap)
    const forged = result(true, 'kernel_confirmed')
    assert.throws(
      () => sealRound(newSettlementPlan(port), forged),
      /confirmation without a sealed judgment/,
    )
    assert.throws(
      () => judgeSealedRound(port, { judgments: [], standing: forged }),
      /confirmation without a sealed judgment/,
    )
  })

  it('a judgment that reads unsealed state diverges loudly, in either direction', () => {
    for (const planned of [true, false]) {
      const { port } = livePort()
      const plan = newSettlementPlan(port)
      let confirmed = planned
      const standing = sealJudgment(plan, () => result(confirmed, 'kernel_verdict'))
      const round = sealRound(plan, standing)
      confirmed = !planned
      assert.throws(() => judgeSealedRound(port, round), /sealed judgment diverged/)
    }
  })
})

describe('projector settlement structure', () => {
  it('both arms prepare on the host and no arm settles through an async adapter', () => {
    assert.deepEqual(Object.keys(GENERATED_ROUTE_SETTLEMENTS), [])
    for (const arm of ARMS) {
      assert.equal(typeof GENERATED_ARM_PREPARATIONS[arm], 'function', arm)
      assert.equal(typeof GENERATED_PROJECTOR_SETTLEMENTS[arm], 'function', arm)
    }
  })

  it('a round settled without its host preparation fails loudly, never as a verdict', () => {
    const core = testProveHostCore()
    const state = { round: 1, exchanges: [], canaries: [], bindings: {} } as unknown as RoundState
    for (const arm of ARMS)
      assert.throws(
        () =>
          GENERATED_PROJECTOR_SETTLEMENTS[arm]({
            envelope: sealRoundEnvelope(core, state),
            ...{ core, state, input: { oracle: arm, script: '' } },
            prepared: { kind: 'transcript' },
          }),
        /settled without its sealed round/,
        arm,
      )
  })
})
