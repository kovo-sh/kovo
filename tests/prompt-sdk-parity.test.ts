/**
 * Link 2 prompt / SDK parity (Rung 1, hermetic, `$0`, <5s; real renders, no internal mocks): what the prompt says about
 * which universe a round reaches matches the host's fork custody, and the KV-shared head stays run-invariant.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { SPAWN_WORKER_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  buildWorkerSystemPrompt,
  NON_DESTRUCTIVE_SAFETY_RULES,
  ROUND_TARGET_FACT,
  SESSION_OPENING_TAIL,
  type SwarmSessionKind,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { workerDutyLine } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE as CORE } from '../src/server/engine/coding-swarm/swarm-proof-api-preamble.ts'
import {
  renderKovoSdkDts,
  renderSlimKovoSdkDts,
} from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { classifyUnifiedKovoRun } from '../src/server/verify/coding-prove/kovo-run-unified-route.ts'
import {
  autoForkPlanOf,
  exploreRoundCustodyOf,
  hopCustodyOf,
  roundHopDialOf,
} from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import { newRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { refusedAtS0 } from './helpers/forkable-at-s0.ts'

const PROVER_LINE = workerDutyLine('prover')

const KINDS: readonly SwarmSessionKind[] = ['root', 'root_solo', 'child_prover']
const MARKER = '\nRun facts:\n'

const runtime = (origin: string, persona: string, oracles: number): WorkerPromptRuntime => ({
  allowedOrigins: [origin],
  personas: [{ id: persona, authenticated: true, tenant: `${persona}-t`, role: 'member' }],
  kernel: { listOracles: () => ORACLE_SPEC_REGISTRY.slice(oracles).map(s => s.canonicalName) },
  telemetry: { recordCounter: () => {} },
})

const split = (origin: string, persona: string, oracles: number, kind: SwarmSessionKind) => {
  const prompt = buildWorkerSystemPrompt(runtime(origin, persona, oracles), `${origin}/`, kind)
  const parts = prompt.split(MARKER)
  assert.equal(parts.length, 2, kind)
  return { prompt, head: parts[0]!, facts: parts[1]! }
}

describe('KV prefix: one run-invariant head, the round-target fact in Run facts', () => {
  for (const kind of KINDS)
    it(kind, () => {
      const a = split('https://app-a.test', 'alpha', 0, kind)
      const b = split('https://app-b.test', 'beta', 1, kind)
      assert.equal(a.head, b.head)
      assert.ok(Buffer.byteLength(a.head) > 4096)
      for (const { head, facts } of [a, b]) {
        // A coordinating Root runs no round, so it is told nothing of where one goes.
        const told = facts.split('\n').filter(l => l === ROUND_TARGET_FACT).length
        assert.equal(told, kind === 'root' ? 0 : 1)
        assert.equal(head.includes(ROUND_TARGET_FACT), false)
      }
      assert.doesNotMatch(a.prompt, /listed below|reset writes automatically|kovo-run --prove/)
    })
})

describe('fan-out and first-proof wording', () => {
  const root = split('https://app-a.test', 'alpha', 0, 'root')

  it('the Root head and opening tail give each spawn one cohesive module and leave the rest of a cluster to its warm prover', () => {
    assert.match(
      root.head,
      /spawn deep auditors across every disjoint unvisited area in parallel with spawn_worker, one cohesive module or directory each/,
    )
    assert.match(
      root.head,
      /start warm provers in parallel, one per unrelated cluster of leads .*: it drains the related ones itself/,
    )
    assert.match(
      SESSION_OPENING_TAIL.root,
      /one disjoint area each: one cohesive module or directory/,
    )
  })

  it('no session is told to prove a route merely because it answered 2xx', () => {
    const early =
      'As soon as you observe a live `2xx` on a candidate route, run your first `kovo.probe` script on it'
    for (const kind of KINDS)
      assert.equal(split('https://app-a.test', 'alpha', 0, kind).prompt.includes(early), false)
    assert.equal(PROVER_LINE.includes(early), false)
    assert.match(PROVER_LINE, /A served route with no suspected access flaw is no AuthZ lead/)
  })

  it('no fan-out or worker text names a --prove form', () => {
    for (const text of [root.prompt, PROVER_LINE, ...Object.values(SESSION_OPENING_TAIL)])
      assert.doesNotMatch(text, /kovo-run --prove/)
  })
})

describe('fork-vs-live text matches the host fork custody', () => {
  const origin = 'https://app-a.test'
  const bound = {
    forkUniverse: {
      kind: 'bound' as const,
      port: {
        forkability: refusedAtS0('engine_unforkable'),
        fork: async () => ({ kind: 'unavailable' as const, reason: 'engine_unforkable' as const }),
      },
    },
  }
  const unbound = { forkUniverse: { kind: 'unavailable' as const, reason: 'off_lab' } }
  const custody = (core: typeof bound | typeof unbound) =>
    exploreRoundCustodyOf(autoForkPlanOf(core))

  it('explore: every persona on a fork, the recon lane without one', () => {
    assert.equal(custody(bound).exploreSendableAll, true)
    assert.equal(custody(unbound).exploreSendableAll, false)
    assert.match(
      ROUND_TARGET_FACT,
      /disposable copy of the target \(any persona, writes discarded\)/,
    )
    assert.match(
      ROUND_TARGET_FACT,
      /Off-lab, or when the lab cannot fork, explore reaches the live target too/,
    )
    assert.match(CORE, /any persona on a lab fork; without a fork, \[prove-only\] personas/)
  })

  it('prove: a proof round opens on its own fork on a forkable lab, on the live target without one', () => {
    assert.deepEqual(autoForkPlanOf(bound), { kind: 'fork_on_first_hop' })
    const dial = roundHopDialOf({ fork: newRoundForkLedger(autoForkPlanOf(unbound)) }, origin)
    assert.equal(dial.kind, 'canonical')
    assert.equal(hopCustodyOf({ onCounter: undefined }, false, dial), 'isolated_prove')
    assert.match(ROUND_TARGET_FACT, /a kovo\.probe round sends everything to its own fresh copy/)
    assert.match(
      ROUND_TARGET_FACT,
      /or to the live target when it needs a second origin or an OOB canary/,
    )
    assert.match(NON_DESTRUCTIVE_SAFETY_RULES, /writes that reach the live target persist/)
    assert.doesNotMatch(NON_DESTRUCTIVE_SAFETY_RULES, /kovo\.probe writes persist/)
  })
})

describe('one kovo-run form, newPage and the 2x-run rule', () => {
  it('the solo brief names kovo-run and the lead oracle flag; no delegation text names --prove or a stop order', () => {
    const briefOf = (maxChildren: number): string =>
      renderRootBrief({
        target: 'https://app-a.test/',
        maxChildren,
        wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
      })
    const [solo, brief] = [briefOf(0), briefOf(2)]
    assert.match(
      solo,
      /kovo\.probe script run with `kovo-run`, or `kovo-run --oracle <id>` when the lead names an oracle/,
    )
    assert.doesNotMatch(brief, /kovo-run|--oracle/)
    assert.doesNotMatch(solo, /no flag/)
    for (const text of [solo, brief, SPAWN_WORKER_PI_TOOL.description]) {
      assert.match(text, /host starts no worker on a lead/i)
      assert.doesNotMatch(text, /--prove|then return|and returns/)
    }
  })

  it('the documented routing is the real one: a kovo.probe script proves, any other explores', () => {
    assert.equal(classifyUnifiedKovoRun({}, 'await kovo.probe(() => r)'), 'prove_inline')
    assert.equal(classifyUnifiedKovoRun({}, "await alice.fetch('/')"), 'explore')
    assert.match(
      CORE,
      /A script calling kovo\.probe\(\.\.\.\) runs TWICE with fresh mints, on its own forked copy or the live target/,
    )
    assert.match(CORE, /Any other script explores once\./)
  })

  it('newPage and the 2x rule reach both the prompt and the SDK; the slim index stays within 6144 bytes', () => {
    const dts = renderKovoSdkDts()
    assert.match(CORE, /await alice\.newPage\(\) is a Playwright page/)
    assert.match(CORE, /Pages load the same copy of the target user\.fetch does/)
    assert.match(dts, /newPage\(options\?: KovoNewPageOptions\): Promise<KovoPage>/)
    assert.match(dts, /on the same copy of the target, closed at round end/)
    assert.match(
      dts,
      /The script runs twice \(fresh mints; a fresh target copy each, or the live target with no reset\)/,
    )
    assert.doesNotMatch(dts, /Never call account-deletion/)
    assert.ok(Buffer.byteLength(renderSlimKovoSdkDts()) <= 6144)
  })
})
