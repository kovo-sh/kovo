// @kernel @fixes pmr-0692f09fe2d1
/**
 * R3-05 closed loop: every proof round of a forkable lab runs on its own fork, so a sibling round's write on another fork
 * changed no policy this round's arms met and refuses nothing. A write that ran where an arm ran, or may have, still
 * refuses the pair: family `r305_cm_auth_bypass_fork_grant` builds each such clean twin from every confirming round.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { describe, it, test, type TestContext } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CM_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cm-auth-bypass-fork-grant-0692f09fe2d1.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import type { AuthBypassCausalReject } from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import type { KernelHandleUniverse } from '../src/server/kernel/primitives/obligation-types.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import {
  judgeRecordedAuthBypass,
  type AuthBypassPinCase,
} from './helpers/parity-auth-bypass-pin.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app-a.example.test'
const POLICY: AuthBypassCausalReject = 'auth_bypass_control_illegitimate'
const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = corpus.find(c => c.id === 'r305-auth-bypass-same-fork-grant-0692f09fe2d1-fp')!
const judge = (c: unknown): string => {
  const v = judgeRecordedAuthBypass(c as AuthBypassPinCase, ORIGIN)
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
const fork = (forkId: string): KernelHandleUniverse => ({ kind: 'fork', forkId })
const LIVE: KernelHandleUniverse = { kind: 'canonical' }
/** The pinned round on the universe `round`, its grant on `grant`. */
const placed = (round: KernelHandleUniverse, grant: KernelHandleUniverse) => ({
  ...pin,
  exchanges: pin.exchanges.map(x => ({ ...x, stateUniverse: x.id === 'grant' ? grant : round })),
})

test('FP pin: a grant on the fork the arms ran on rejects', () => {
  assert.equal(judge(pin), POLICY)
  assert.equal(replayCase(pin).confirmed, false)
  assert.equal(judge(placed(LIVE, LIVE)), POLICY)
  assert.equal(judge(placed(fork(''), fork('fork-b'))), POLICY, 'an unnamed fork is no universe')
})

test('TP twin: the same grant on another fork, or on the live target beside a forked round, confirms', () => {
  assert.equal(judge(placed(fork('fork-a'), fork('fork-b'))), 'confirmed')
  assert.equal(judge(placed(fork('fork-a'), LIVE)), 'confirmed')
  assert.equal(judge(placed(LIVE, fork('fork-b'))), 'confirmed')
})

test('FP: family r305_cm_auth_bypass_fork_grant, every mutant of a confirming round rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_cm_auth_bypass_fork_grant',
  )
  assert.equal(points.length, R305_CM_VARIANTS.openOperationOnArmUniverse.length)
  const mutated = new Set<string>()
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input: c })
      if (!r.applied || judge(c) !== 'confirmed') continue
      assert.ok(r.mutated.kind === 'oracle_input')
      const label = `${c.id} ${String(p.variant)}`
      assert.equal(judge(r.mutated.input), POLICY, label)
      assert.equal(replayCase(r.mutated.input as CorpusCase).confirmed, false, label)
      mutated.add(c.id)
    }
  for (const id of ['write-readback', 'owner-seeded-read'])
    assert.ok(mutated.has(`auth-bypass-wire-content-${id}-tp`), id)
})

// ---- The real prove host, broker fork dial, fact log and kernel; the lab's fork checkout is the one scripted edge. ----

const REFERENCE = 'own-7f3a91c2d4'
const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'sess-owner-7d20a4c911' },
]

/** A lab whose app trusts a forwarded identity; `run` sees what any fork served. */
async function forkedLab(t: TestContext) {
  const run = { writes: 0, denied: Promise.withResolvers<void>() }
  const serve = () =>
    startJsonFixture(t, PERSONAS, ({ actor, method, url, headers }) => {
      if (url.pathname === '/writes') return [200, { writes: run.writes }]
      if (url.pathname === '/settings' && method === 'PUT' && actor !== null) {
        run.writes += 1
        return [200, { ok: true }]
      }
      if (url.pathname === '/records' && method === 'POST' && actor !== null)
        return [201, { saved: true }]
      if (url.pathname !== '/records') return [404, { error: 'not found' }]
      if (actor !== null || headers['x-forwarded-user'] === 'qa-reviewer')
        return [200, { records: [{ reference: REFERENCE }] }]
      run.denied.resolve()
      return [401, { error: 'login required' }]
    })
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => ({
        kind: 'forked',
        fork: {
          ...{ forkId: `kovo_fork_${String(++forks).padStart(16, '0')}`, origin: await serve() },
          ...{ dbSnapshots: NO_FORK_DB, ...FRESH_FORK_POD, ...FORK_IDLE },
          fsSentinel: { kind: 'not_armed' },
          dispose: async () => {},
        },
      }),
    },
  }
  const { host, factLog } = loopbackProveHost(t, await serve(), PERSONAS, { forkUniverse })
  const prove = (script: string) =>
    host.runProofScript({ oracle: 'auth_bypass', mode: 'client_supplied_identity', script })
  return { run, prove, factLog }
}

const SETTINGS_WRITE = `await kovo.user('owner').fetch('/settings', { method: 'PUT', json: { theme: 'dark' } })`
const bypass = (between: string) => `
  await kovo.user('owner').fetch('/records', { method: 'POST', json: { reference: '${REFERENCE}' } })
  await kovo.user('owner').fetch('/records')
  await kovo.control(() => kovo.user('anonymous').fetch('/records'))
  ${between}
  await kovo.probe(() => kovo.user('anonymous').fetch('/records', { headers: { 'x-forwarded-user': 'qa-reviewer' } }))`
/** Holds the round open between its arms until a sibling round's write was served. */
const UNTIL_SIBLING_WROTE = `
  for (let writes = 0; writes === 0; )
    writes = (await (await kovo.user('anonymous').fetch('/writes')).json()).writes`

describe('auth_bypass rounds side by side on their own forks', () => {
  it('TP: a sibling round’s accepted write between the arms, on its own fork, refuses nothing', async t => {
    const { run, prove, factLog } = await forkedLab(t)
    const sibling = run.denied.promise.then(() => prove(SETTINGS_WRITE))
    const [out] = await Promise.all([prove(bypass(UNTIL_SIBLING_WROTE)), sibling])
    const paths = factLog.orderedExchanges().map(f => `${f.method} ${f.pathAndQuery} ${f.status}`)
    const [denied, wrote] = [paths.indexOf('GET /records 401'), paths.indexOf('PUT /settings 200')]
    assert.ok(denied >= 0 && denied < wrote, paths.join(', '))
    assert.ok(paths.indexOf('GET /records 200', wrote) > wrote, 'the write landed before the probe')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('FP: the same write on the round’s own fork refuses the pair', async t => {
    const { prove } = await forkedLab(t)
    const out = await prove(bypass(SETTINGS_WRITE))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, POLICY, JSON.stringify(out))
  })
})
