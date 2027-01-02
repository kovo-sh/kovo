// @kernel @fixes pmr-f91df0c23e73
/**
 * R3-05 closed loop: a credited readback is held only against its own state universe. A sibling round's read on another
 * lab fork is no reread of it, and a sibling's write there explains no loss here. Family
 * `r305_dl_auth_bypass_foreign_fork_loss` builds the dropped-write twins from every confirming state-delta round.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DL_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dl-auth-bypass-foreign-fork-loss-f91df0c23e73.mts'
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

const UNPROVEN: AuthBypassCausalReject = 'auth_bypass_content_unproven'
const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = corpus.find(
  c => c.id === 'r305-auth-bypass-foreign-fork-explained-loss-f91df0c23e73-fp',
)!
const judge = (c: unknown): string => {
  const v = judgeRecordedAuthBypass(c as AuthBypassPinCase, 'https://app-a.example.test')
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
const fork = (forkId: string): KernelHandleUniverse => ({ kind: 'fork', forkId })
const LIVE: KernelHandleUniverse = { kind: 'canonical' }
const UNATTESTED: KernelHandleUniverse = { kind: 'unattested' }
/** The pinned run without the exchanges `drop`, each exchange of `at` on that universe. */
const placed = (at: Record<string, KernelHandleUniverse>, drop: readonly string[] = []) => ({
  ...pin,
  exchanges: pin.exchanges
    .filter(x => !drop.includes(x.id))
    .map(x => (at[x.id] === undefined ? x : { ...x, stateUniverse: at[x.id] })),
})

test('FP pin: only a write surely on the readback’s own fork explains the loss', () => {
  assert.equal(judge(pin), UNPROVEN)
  assert.equal(replayCase(pin).confirmed, false)
  for (const place of [LIVE, UNATTESTED, fork('')])
    assert.equal(judge(placed({ sibling_write: place })), UNPROVEN, JSON.stringify(place))
  assert.equal(judge(placed({ sibling_write: fork('fork-a') })), 'confirmed', 'TP twin')
})

test('TP: a read of another fork that lacks the value is no reread; one that may be this fork’s is', () => {
  const later = (place: KernelHandleUniverse) => judge(placed({ later: place }, ['sibling_write']))
  assert.equal(later(fork('fork-b')), 'confirmed')
  assert.equal(later(LIVE), 'confirmed')
  assert.equal(later(fork('fork-a')), UNPROVEN)
  assert.equal(later(UNATTESTED), UNPROVEN)
})

test('FP: a before or after read of another fork shows no change the probe made', () => {
  const drop = ['sibling_write', 'later']
  assert.equal(judge(placed({}, drop)), 'confirmed')
  for (const read of ['before', 'after'])
    assert.equal(judge(placed({ [read]: fork('fork-b') }, drop)), UNPROVEN, read)
})

test('FP: reads surely of two forks show no change, though the unattested arms may be on either', () => {
  const readsOn = (before: string, after: string) => {
    const at = { before: fork(before), ctl: UNATTESTED, prb: UNATTESTED, after: fork(after) }
    return judge(placed(at, ['sibling_write', 'later']))
  }
  assert.equal(readsOn('fork-a', 'fork-b'), UNPROVEN)
  assert.equal(readsOn('fork-a', 'fork-a'), 'confirmed', 'TP twin')
})

test('FP pin: a round write of no attested universe explains no loss', () => {
  const unplaced = corpus.find(
    c => c.id === 'r305-review-auth-bypass-unattested-write-excuse-15c133ffc0-fp',
  )!
  const onRoundFork = unplaced.exchanges.map(x => ({ ...x, stateUniverse: fork('fork-a') }))
  assert.equal(judge(unplaced), UNPROVEN)
  assert.equal(judge({ ...unplaced, exchanges: onRoundFork }), 'confirmed', 'TP twin')
})

test('FP: family r305_dl_auth_bypass_foreign_fork_loss, every mutant of a confirming round rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_dl_auth_bypass_foreign_fork_loss',
  )
  assert.equal(points.length, R305_DL_VARIANTS.dropWriteBesideForeignWrite.length)
  const mutated = new Set<string>()
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input: c })
      if (!r.applied || judge(c) !== 'confirmed') continue
      assert.ok(r.mutated.kind === 'oracle_input')
      const label = `${c.id} ${String(p.variant)}`
      assert.equal(judge(r.mutated.input), UNPROVEN, label)
      assert.equal(replayCase(r.mutated.input as CorpusCase).confirmed, false, label)
      mutated.add(c.id)
    }
  assert.ok(mutated.has('auth-bypass-wire-content-write-readback-tp'))
})

// ---- The real prove host, broker fork dial, fact log and kernel; the lab's fork checkout is the one scripted edge. ----

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'sess-owner-7d20a4c911' },
]

/** A lab whose every fork holds its own banner and trusts a forwarded identity on its write. */
async function forkedLab(t: TestContext) {
  const wrote = Promise.withResolvers<void>()
  const sibling = { reads: 0 }
  const serve = () => {
    let text = 'welcome'
    return startJsonFixture(t, PERSONAS, ({ actor, method, url, headers, json }) => {
      if (url.pathname === '/sibling') return [200, { reads: sibling.reads }]
      if (url.pathname !== '/banner') return [404, { error: 'not found' }]
      if (actor === null && headers['x-forwarded-user'] !== 'qa-reviewer')
        return [401, { error: 'login required' }]
      if (method === 'POST') {
        text = String(json.text)
        return [200, { ok: true }]
      }
      if (text !== 'welcome') wrote.resolve()
      return [200, { text }]
    })
  }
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
  return { wrote, sibling, prove, factLog }
}

test('TP: a sibling round’s same read of its own untouched fork does not refute a held write', async t => {
  const { wrote, sibling, prove, factLog } = await forkedLab(t)
  const readBeside = wrote.promise
    .then(() => prove(`await kovo.user('owner').fetch('/banner')`))
    .finally(() => (sibling.reads += 1))
  const [out] = await Promise.all([
    prove(`
      const { owner, anon } = kovo.users
      const json = { text: 'banner-' + kovo.mint('mutationCanary') }
      await owner.fetch('/banner')
      await kovo.control(() => anon.fetch('/banner', { method: 'POST', json }))
      await kovo.probe(() => anon.fetch('/banner',
        { method: 'POST', json, headers: { 'x-forwarded-user': 'qa-reviewer' } }))
      await owner.fetch('/banner')
      for (let reads = 0; reads === 0; )
        reads = (await (await anon.fetch('/sibling')).json()).reads`),
    readBeside,
  ])
  const served = factLog
    .orderedExchanges()
    .filter(f => f.method === 'GET' && f.pathAndQuery === '/banner')
    .map(f => String(f.rawResponseBody).includes('welcome'))
  assert.ok(served.indexOf(true, served.indexOf(false)) > 0, `sibling read landed: ${served}`)
  assert.equal(out.confirmed, true, JSON.stringify(out).slice(0, 800))
})
