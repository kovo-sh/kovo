/**
 * A lead's named oracle reaches the worker that proves it as a runnable flag (rung 1, hermetic, `$0`): the brief carries
 * `kovo-run --oracle <id> --dry-run`, the lead's own board line names the id, the solo Root brief no longer denies the flag,
 * and the text rides `messages[2]` only (`messages[0..1]` stay byte-identical with and without a lead).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  isZeroEgressKovoRun,
  parseKovoRunCommand,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { focusedWorkerBrief } from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import { parseSourceOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { renderSwarmBoardEvent, SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  buildWorkerSystemPrompt,
  sessionKindOf,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { workerDutyLine } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { proofRegistryContractOf } from '../src/server/verify/coding-prove/prove-script-preflight.ts'

const PROVER_LINE = workerDutyLine('prover')

const ORIGIN = 'http://127.0.0.1:9'
const ORACLES = [
  'browser_cswsh',
  'browser_sso',
  'browser_csrf',
  'forced_session_invalidation',
  'file_boundary',
  'blind_exec_sentinel',
] as const

/** An open lead, through the real board. */
function postedLead(oracle: string | null) {
  const board = new SwarmBoard()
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
  return board.leads.openRows()[0]!.lead
}

test('the brief template and the lead line name the oracle as a command the host accepts, at zero requests', () => {
  const template = '`kovo-run --oracle <id> --dry-run`'
  assert.ok(PROVER_LINE.includes(template))
  for (const oracle of ORACLES) {
    const line = renderSwarmBoardEvent(postedLead(oracle))
    assert.match(line, new RegExp(`^#1 lead .*\\b${oracle}\\b`))
    const argv = template.replaceAll('`', '').replace('<id>', oracle).split(' ').slice(1)
    const parsed = parseKovoRunCommand(argv)
    assert.ok(typeof parsed !== 'string' && parsed.kind === 'prove', String(parsed))
    assert.equal(parsed.oracle, oracle)
    assert.equal(isZeroEgressKovoRun(argv), true)
    assert.equal(proofRegistryContractOf({ oracle, script: '' }).ready, true, oracle)
  }
})

test('a lead naming no oracle gets no flag', () => {
  const line = renderSwarmBoardEvent(postedLead(null))
  assert.match(line, /^#1 lead /)
  assert.doesNotMatch(line, /--oracle|--dry-run|null/)
})

test('the solo Root and area worker briefs point at the lead oracle instead of denying the flag', () => {
  const briefOf = (maxChildren: number): string =>
    renderRootBrief({
      ...{ target: `${ORIGIN}/`, maxChildren },
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
  const rootBrief = briefOf(0)
  // A Root with sub-workers proves nothing itself, so its brief names no flag at all.
  assert.doesNotMatch(briefOf(4), /no flag|--oracle/)
  assert.doesNotMatch(rootBrief, /no flag/)
  assert.match(rootBrief, /`kovo-run --oracle <id> --dry-run`/)
  assert.match(
    PROVER_LINE.slice(PROVER_LINE.indexOf('Step B,')),
    /`kovo-run --oracle <id>` when the lead names an oracle/,
  )
})

test('a spawn with and without a lead keeps a byte-identical messages[0..1]; the oracle rides messages[2]', () => {
  const posted = postedLead('browser_cswsh')
  const messagesOf = (lead: typeof posted | null): readonly string[] => {
    const brief = focusedWorkerBrief(
      { duty: 'prover', attempt: null, forkFrom: null, lead, packet: null },
      null,
      'B',
    )
    const system = buildWorkerSystemPrompt(
      {
        allowedOrigins: [ORIGIN],
        personas: [],
        kernel: { listOracles: () => ['cross_tenant_read'] },
        telemetry: { recordCounter: () => {} },
      },
      `${ORIGIN}/`,
      sessionKindOf({ kind: 'subworker', duty: 'prover', brief }),
    )
    return [system, 'shared plane facts', brief]
  }
  const [plain, onLead] = [messagesOf(null), messagesOf(posted)]
  assert.equal(JSON.stringify(plain.slice(0, 2)), JSON.stringify(onLead.slice(0, 2)))
  assert.match(onLead[2]!, /\n\[lead\] #1 lead .*browser_cswsh/)
  assert.doesNotMatch(plain[2]!, /browser_cswsh/)
  assert.doesNotMatch(onLead[0]!, /--oracle browser_cswsh|when the lead names an oracle/)
})
