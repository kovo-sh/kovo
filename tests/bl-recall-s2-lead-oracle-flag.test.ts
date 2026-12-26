/**
 * A lead's named oracle reaches its prover as a runnable flag (rung 1, hermetic, `$0`): the claim line carries
 * `kovo-run --oracle <id> --dry-run`, the Root and `[prover]` briefs no longer deny the flag, and the text rides
 * `messages[2]` only (`messages[0..1]` stay byte-identical across finder and prover).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { heldLeadLine } from '../src/server/engine/coding-swarm/board-lead-lifecycle.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  isZeroEgressKovoRun,
  parseKovoRunCommand,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { focusedWorkerBrief } from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import { parseSourceOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  buildWorkerSystemPrompt,
  sessionKindOf,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  renderWorkerModeLine,
  type WorkerMode,
} from '../src/server/engine/coding-swarm/worker-mode.ts'
import { proofRegistryContractOf } from '../src/server/verify/coding-prove/prove-script-preflight.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ORACLES = [
  'browser_cswsh',
  'browser_sso',
  'browser_csrf',
  'forced_session_invalidation',
  'file_boundary',
  'blind_exec_sentinel',
] as const

/** The lead a prover is started on, through the real board. */
function queuedLead(oracle: string | null) {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const route = parseSourceOperationKey('POST /items')
  board.postLead(
    'w9',
    'src/items',
    'check skipped',
    { kind: 'model_authored' },
    {
      origin: null,
      route,
      oracle,
    },
  )
  return board.leads.proverQueue()[0]!.lead
}

test('the claim line names the lead oracle as a command the host accepts, at zero requests', () => {
  for (const oracle of ORACLES) {
    const line = heldLeadLine(queuedLead(oracle))
    assert.ok(line.includes(`\`kovo-run --oracle ${oracle} --dry-run\``), line)
    assert.ok(line.includes(`run your proof script with \`kovo-run --oracle ${oracle}\``), line)
    assert.match(line, /^\[board\] You hold the claim on lead #1\. It is your one lead/)
    const argv = ['--oracle', oracle, '--dry-run']
    const parsed = parseKovoRunCommand(argv)
    assert.ok(typeof parsed !== 'string' && parsed.kind === 'prove', String(parsed))
    assert.equal(parsed.oracle, oracle)
    assert.equal(isZeroEgressKovoRun(argv), true)
    assert.equal(proofRegistryContractOf({ oracle, script: '' }).ready, true, oracle)
  }
})

test('a lead naming no oracle gets no flag', () => {
  for (const oracle of [null, '', '  ']) {
    const line = heldLeadLine(queuedLead(oracle))
    assert.doesNotMatch(line, /--oracle|--dry-run|null/)
    assert.match(line, /^\[board\] You hold the claim on lead #1\. It is your one lead/)
  }
})

test('the Root and prover briefs point at the lead oracle instead of denying the flag', () => {
  const rootBrief = renderRootBrief({
    target: `${ORIGIN}/`,
    targetMode: { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: ORIGIN },
    maxChildren: 4,
    wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
  })
  assert.doesNotMatch(rootBrief, /no flag/)
  assert.match(rootBrief, /`kovo-run --oracle <id> --dry-run`/)
  const prover = renderWorkerModeLine('prover')
  assert.match(
    prover.slice(prover.indexOf('Step B,')),
    /`kovo-run --oracle <id>` when the lead names an oracle/,
  )
})

test('finder and prover keep a byte-identical messages[0..1]; the flag rides messages[2]', () => {
  const lead = queuedLead('browser_cswsh')
  const messagesOf = (mode: WorkerMode): readonly string[] => {
    const held = mode === 'prover' ? lead : null
    const brief = focusedWorkerBrief(
      { mode, attempt: null, lead: held, packet: null },
      null,
      held === null ? 'B' : heldLeadLine(held),
    )
    const system = buildWorkerSystemPrompt(
      {
        allowedOrigins: [ORIGIN],
        personas: [],
        repo: null,
        kernel: { listOracles: () => ['cross_tenant_read'] },
        telemetry: { recordCounter: () => {} },
      },
      `${ORIGIN}/`,
      sessionKindOf({ kind: 'subworker', brief }),
    )
    return [system, 'shared plane facts', brief]
  }
  const [finder, prover] = [messagesOf('finder'), messagesOf('prover')]
  assert.equal(JSON.stringify(finder.slice(0, 2)), JSON.stringify(prover.slice(0, 2)))
  assert.ok(prover[2]!.includes('kovo-run --oracle browser_cswsh --dry-run'))
  assert.doesNotMatch(prover[0]!, /--oracle browser_cswsh|when the lead names an oracle/)
})
