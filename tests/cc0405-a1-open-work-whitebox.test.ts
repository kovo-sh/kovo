/**
 * One open-work path for every target mode (Rung 1, `$0`, < 5s): the real prompt builders hand white-box, hybrid and
 * black-box sessions the same `kovo-board open` frontier, after the related leads and before `end_task`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import type { TargetMode } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import {
  SESSION_OPENING_TAIL,
  SESSION_STATIC_HEAD,
  forkedProverRules,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  FORKED_PROVER_LINE,
  workerDutyLine,
} from '../src/server/engine/coding-swarm/worker-mode.ts'

const TARGET = 'http://app-a.test'
const BLACKBOX: TargetMode = { kind: 'blackbox', liveBaseUrl: TARGET }
const MOUNTED: readonly TargetMode[] = [
  { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: TARGET },
  { kind: 'hybrid', repoRoot: '/repos', liveBaseUrl: TARGET },
]

const openWorkOf = (targetMode: TargetMode): string[] =>
  renderRootBrief({
    target: TARGET,
    targetMode,
    maxChildren: 4,
    wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
  })
    .split('\n')
    .filter(line => /^(?:Open work: |Warm workers pull )/.test(line))

function assertInOrder(text: string, steps: readonly string[]): void {
  let from = 0
  for (const step of steps) {
    const at = text.indexOf(step, from)
    assert.ok(at >= from, `missing or out of order: ${step}`)
    from = at + step.length
  }
}

describe('open work with source mounted', () => {
  it('the Root brief carries the black-box open-work lines byte for byte', () => {
    const blackbox = openWorkOf(BLACKBOX)
    assert.equal(blackbox.length, 2)
    assert.match(blackbox[0]!, /^Open work: kovo-board open lists every row nobody else holds/)
    for (const mode of MOUNTED) assert.deepEqual(openWorkOf(mode), blackbox, mode.kind)
  })

  it('every prover brief ends on the open rows, and an auditor is never sent to claim one', () => {
    const covered =
      'Area covered: `kovo-board open` lists the operations with proofs left that nobody else holds; ' +
      "`kovo-board claim 'METHOD /path'` takes one."
    for (const line of [
      workerDutyLine('prover', 'mounted'),
      workerDutyLine('prover', 'black_box'),
      FORKED_PROVER_LINE,
    ])
      assert.ok(line.endsWith(` ${covered}`), line.slice(-200))
    for (const text of [workerDutyLine('auditor', 'mounted'), SESSION_STATIC_HEAD.child_auditor])
      assert.doesNotMatch(text, /kovo-board (?:open|claim)/)
  })

  it('a fresh and a forked prover drain related leads, then claim open rows, then end', () => {
    const rules = forkedProverRules({ personas: [], kernel: { listOracles: () => [] } })
    for (const text of [SESSION_STATIC_HEAD.child_prover, rules])
      assertInOrder(text, [
        'run `kovo-board leads --open`',
        '`kovo-board claim <lead#>`',
        'If none looks related or the queue is empty, claim a row of `kovo-board open`',
        "`kovo-board claim 'METHOD /path'`",
        'When no row is left that you can work on, call end_task({ summary })',
      ])
    assertInOrder(SESSION_OPENING_TAIL.child_prover, ['related open ones', '`kovo-board open`'])
  })
})
