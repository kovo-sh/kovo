/**
 * One kernel evaluation per settlement judgment (Rung 1: <5s, $0, real 127.0.0.1 app -> production broker -> prove host ->
 * production kernel -> live KIS taps), its effects held by the pass's judge buffer (`projector/judge-buffer.ts`):
 *   - every judged round runs the kernel once and leaves one KIS row, for the vulnerable twin and its clean twin;
 *   - the shared-catalog clean twin, which the kernel alone confirms, is vetoed with no confirmed KIS row (0 FP);
 *   - an evaluation reaches the round's settlement tap only at the commit, once; a dropped one never does;
 *   - a judge or a preparation that throws leaves no snapshot, no counter and no tap record.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import {
  createKernel,
  type BoundKernel,
  type TenancyCanaryInput,
} from '../../src/server/kernel/index.ts'
import { openJudgeBuffer } from '../../src/server/verify/coding-prove/projector/judge-buffer.ts'
import type { JudgePort } from '../../src/server/verify/coding-prove/projector/kernel-kis-judge.ts'
import { BASELINE_CUSTODY_VETO_COUNTER } from '../../src/server/verify/coding-prove/support/cross-tenant-controls.ts'
import {
  openSettlementTap,
  tappedSettlementKernel,
  tapSettlement,
} from '../../src/server/verify/coding-prove/prove-settlement-tenancy-tap.ts'
import { boundKernelSnapshotTestPort } from '../helpers/prove-host-test-ports.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from '../helpers/universal-prove-loopback.ts'
import { judgeRecordedTenancy } from '../helpers/recorded-tenancy-round.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ITEM = '0b5e9c4e-6f0e-4d1f-9a43-3f2c1d7e8a90'
const JUDGED = 'coding_prove.projector.pure_settled.tenancy_canary'
const PERSONAS: readonly LoopbackPersona[] = ['a', 'b', 'c'].map(x => ({
  handle: `org_${x}`,
  tenant: `tenant-${x}`,
  role: 'admin',
  token: `sess-org-${x}-4b1f0c77d2`,
}))

/** `shared`: a catalog every tenant is served (clean); `leaky`: tenant-a's document, also served to tenant-b. */
type App = 'shared' | 'leaky'

function itemsApp(app: App) {
  const item = { id: ITEM, body: 'Dear customer, reference 7f1d0c55' }
  return ({ actor, url }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    const lists = app === 'shared' || actor === 'org_a'
    if (url.pathname === '/api/gallery') return [200, { items: lists ? [item] : [] }]
    if (url.pathname === '/api/items') return [200, { items: [] }]
    if (url.pathname !== `/api/items/${ITEM}`) return [404, { error: 'not_found' }]
    return app === 'leaky' && actor === 'org_c' ? [403, { error: 'forbidden' }] : [200, item]
  }
}

const readScript = (control: boolean) => `
  const get = (who, url) => kovo.http(who, { method: 'GET', url })
  const { items } = await (await get('org_a', '/api/gallery')).json()
  const item = '/api/items/' + items[0].id
  await get('org_a', item)
  kovo.bind({ attackerBaseline: await get('org_b', '/api/items') })
  ${control ? "kovo.bind({ control: await get('org_c', item) })" : ''}
  await kovo.diff({ probe: () => get('org_b', item) })
`

/** One declared read proof with the production kernel's tenancy evaluations recorded as they run. */
async function prove(t: TestContext, app: App) {
  const origin = await startJsonFixture(t, PERSONAS, itemsApp(app))
  const kis = loopbackKisCapture(origin, PERSONAS)
  const kernel = createKernel()
  const evaluated: { readonly input: TenancyCanaryInput; readonly confirmed: boolean }[] = []
  const judgeRecordedTenancy: BoundKernel['evaluateTenancyCanary'] = input => {
    const verdict = judgeRecordedTenancy(input)
    evaluated.push({ input, confirmed: verdict.confirmed })
    return verdict
  }
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, {
    kernel: { ...kernel, judgeRecordedTenancy },
    kernelSnapshots: kis.port,
  })
  const script = readScript(app === 'leaky')
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  return { out, evaluated, rows: kis.rows, count: (name: string) => counters.get(name) ?? 0 }
}

describe('one kernel evaluation per judgment', () => {
  test('the vulnerable twin confirms: one evaluation and one confirmed KIS row per round', async t => {
    const { out, evaluated, rows, count } = await prove(t, 'leaky')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(evaluated.length, 2, 'two rounds, one evaluation each')
    assert.equal(count(JUDGED), evaluated.length)
    assert.deepEqual(
      rows.map(r => r.outcome),
      ['confirmed', 'confirmed'],
    )
  })

  test('the shared-catalog clean twin is vetoed after its one evaluation, with no confirmed KIS row', async t => {
    const { out, evaluated, rows, count } = await prove(t, 'shared')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_same_operation_denied_control')
    assert.equal(evaluated.filter(e => e.confirmed).length, 1, 'the kernel alone confirms it')
    assert.equal(count(JUDGED), evaluated.length)
    assert.equal(count(BASELINE_CUSTODY_VETO_COUNTER), 1)
    assert.deepEqual(
      rows.filter(r => r.outcome === 'confirmed'),
      [],
    )
  })
})

describe('the judge buffer holds every effect until its commit', () => {
  /** SYNTHETIC minimal claim: the buffer relays whatever the production kernel answers, here a refusal. */
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: ITEM,
    hostMintLedger: [],
    priorRunGrants: [],
    probeExchange: {
      ...{ exchangeId: 'probe', seq: 1, method: 'GET', status: 200 },
      ...{ origin: 'http://127.0.0.1:9', path: `/api/items/${ITEM}`, responseBody: '{}' },
      ...{ actorPersona: 'org_b', actorTenant: 'tenant-b' },
    },
  }
  const { confirmed: direct } = judgeRecordedTenancy(input)

  /** A live port over the tapped production kernel, and one evaluation of the claim through it. */
  function harness() {
    const seen: string[] = []
    const port: JudgePort = {
      kernel: tappedSettlementKernel(createKernel()),
      kernelSnapshots: boundKernelSnapshotTestPort({
        onDirectKernelEvaluated: ids => void seen.push(`kis:${ids.join()}`),
      }),
      onCounter: name => void seen.push(`count:${name}`),
    }
    const evaluate =
      (id: string) =>
      (held: JudgePort): boolean => {
        const { confirmed } = held.kernel.evaluateTenancyCanary(input)
        held.onCounter?.(id)
        if (held.kernelSnapshots.kind === 'bound')
          held.kernelSnapshots.onDirectKernelEvaluated([id])
        return confirmed
      }
    return { port, seen, evaluate, tap: openSettlementTap() }
  }

  test('the settlement tap reads a committed evaluation once, and never a dropped one', () => {
    const { port, seen, evaluate, tap } = harness()
    tapSettlement(tap, () => {
      const buffer = openJudgeBuffer(port)
      assert.equal(buffer.judge(evaluate('kept')), direct, 'the verdict is live at once')
      assert.equal(buffer.hold(evaluate('dropped')).value, direct)
      assert.deepEqual([tap.tenancy.length, seen], [0, []])
      buffer.commit()
      buffer.commit()
    })
    assert.equal(tap.tenancy.length, 1)
    assert.deepEqual(seen, ['count:kept', 'kis:kept'])
  })

  test('an evaluation a later pass adopts again is released once', () => {
    const { port, seen, evaluate } = harness()
    const [first, second] = [openJudgeBuffer(port), openJudgeBuffer(port)]
    const held = first.hold(evaluate('bracket'))
    const result = { confirmed: true, reasonCode: 'kernel_confirmed' }
    // The first pass ended before its commit: the pass that adopts the bracket's evaluation commits it.
    first.adopt(held, result)
    second.adopt(held, result)
    assert.equal(second.seal(result).commit(), result)
    first.commit()
    assert.deepEqual(seen, ['count:bracket', 'kis:bracket'])
  })

  test('a throw commits 0 snapshots', async () => {
    const { port, seen, evaluate, tap } = harness()
    const buffer = openJudgeBuffer(port)
    const boom = (held: JudgePort): never => {
      evaluate('thrown')(held)
      throw new Error('judge failed')
    }
    tapSettlement(tap, () => assert.throws(() => buffer.judge(boom), /judge failed/))
    tapSettlement(tap, () => buffer.commit())
    // A preparation whose next send fails after an evaluation never reaches its builder's commit.
    const prepare = async () => {
      openJudgeBuffer(port).judge(evaluate('unsent'))
      throw new Error('send failed')
    }
    await assert.rejects(tapSettlement(tap, prepare), /send failed/)
    assert.deepEqual([tap.tenancy.length, seen], [0, []])
  })
})
