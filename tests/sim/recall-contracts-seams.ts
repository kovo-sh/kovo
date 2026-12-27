/**
 * Recall contract cells of guards no simulated scan reaches: a stored write proven in a browser, a prompt head the host
 * rewrote mid-branch, an attached stack without a database. Each drives the real product seam, on no clock and no seed.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { newRun } from '../../src/domain.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type { ContextMessage } from '../../src/server/engine/engine-contracts.ts'
import { createKvPrefixGuard } from '../../src/server/engine/live-turn-kv-prefix.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import { checkoutFork } from '../../src/server/verify/coding-prove/prove-fork-checkout.ts'
import { ProveRoundClock } from '../../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  captureCausalProofSnapshot,
  saveKernelInputSnapshot,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  checkKisParity,
  readBackPersistedKis,
} from '../../src/server/verify/replay/kis-live-parity.ts'
import { attached, ORIGIN, STATELESS } from '../helpers/attached-stack.ts'
import { SINK_NONCE } from '../helpers/browser-sink-custody.ts'
import { boundForkUniverse } from '../helpers/fork-db-ports.ts'
import { PRG_ORIGIN, PRG_VIEW, prgRound, SECRET_A } from '../helpers/prg-stored-write-round.ts'
import { STORE_SCRATCH_ROOT } from '../helpers/store-scratch-root.ts'
import { openPrimedStore } from '../helpers/store-template.ts'
import type { TwinMode } from './sim-loopback-edge.ts'
import { newSharedRoundForkLedger } from '../../src/server/verify/coding-prove/prove-fork-round-ledger.ts'

/** Drives one seam under the caller's contract scope; returns what the kernel confirmed. */
type SeamCell = (twin: TwinMode) => Promise<readonly string[]>

/** A form led by an anti-forgery token, answered `302`: its stored capsule replays to the verdict the live one got. */
const prgReplay: SeamCell = async twin => {
  using cleanup = new DisposableStack()
  const dir = mkdtempSync(join(STORE_SCRATCH_ROOT, 'kovo-sim-prg-'))
  cleanup.defer(() => rmSync(dir, { recursive: true, force: true }))
  const store = openPrimedStore(dir)
  cleanup.defer(() => store.close())
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: [PRG_ORIGIN], environment: 'public' },
  })
  const { id: runId } = store.createRun(
    newRun.parse({ requestId: randomUUID(), projectId, goal: 'kis', capabilityTier: 2 }),
  )
  const request = prgRound({
    // The hardened build bounces the write to its login page: nothing was stored.
    location: twin === 'vulnerable' ? PRG_VIEW : '/login?next=%2Fitems',
    body: `csrf_token=${SECRET_A}&note=${SINK_NONCE}`,
  })
  const verdict = createKernel().evaluateCausalProof(request)
  const live = captureCausalProofSnapshot(request, verdict, { opId: 'op-prg' })
  const saved = saveKernelInputSnapshot(store, live, { runId })
  assert.ok(saved.saved, 'the capsule was stored')
  const { snapshotJson } = saved.row
  checkKisParity(live, readBackPersistedKis(store, { runId, snapshotJson }, live).parity)
  return live.verdict.confirmed ? ['browser_exec stored write'] : []
}

/** The host rewrites the branch dossier between two turns: the model is still sent the head its cache holds. */
const kvHeadDrift: SeamCell = async () => {
  const guard = createKvPrefixGuard()
  const turnOf = (dossier: string): readonly ContextMessage[] => [
    { role: 'system', content: 'rules' },
    { role: 'user', content: dossier },
    { role: 'user', content: 'go on' },
  ]
  const opened = guard.apply('branch', 0, turnOf('coverage: 0 routes'))
  const rewritten = guard.apply('branch', 1, turnOf('coverage: 3 routes'))
  assert.deepEqual(rewritten.messages.slice(0, 2), opened.messages.slice(0, 2))
  assert.match(
    rewritten.messages.at(-1)!.content,
    /coverage: 3 routes/,
    'the rewrite went to the tail',
  )
  return []
}

/** Over the real attach router and its `docker` child: one survey settles the stack, and no checkout opens the target. */
const attachNoLabDb: SeamCell = async () => {
  await using cleanup = new AsyncDisposableStack()
  const { signal } = new AbortController()
  const after = (fn: unknown) => cleanup.defer(async () => void (await (fn as () => unknown)()))
  const stack = attached({ signal, after }, STATELESS)
  const forkUniverse = boundForkUniverse(stack.port)
  const core = { forkUniverse, targetOrigin: ORIGIN, onCounter: () => {} }
  for (let round = 0; round < 3; round += 1) {
    const clock = new ProveRoundClock(liveHostRuntime)
    const { kind } = await checkoutFork(core, {
      ...{ signal, clock, explore: false },
      ...{ round: 1, mints: new Map(), oobMints: [], fork: newSharedRoundForkLedger() },
    })
    assert.equal(kind, 'failed', 'a refused checkout never opens the live target')
  }
  assert.equal(stack.state.discoveries, 1, 'one survey settles it')
  return []
}

export const SEAM_CELLS: ReadonlyMap<string, SeamCell> = new Map([
  ['prg-kis-replay', prgReplay],
  ['kv-head-drift', kvHeadDrift],
  ['attach-no-lab-db', attachNoLabDb],
])
