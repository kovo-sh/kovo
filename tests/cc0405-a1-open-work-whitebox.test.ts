/**
 * One open-work path (Rung 1, `$0`, < 5s): the real prompt builders hand every session the same `kovo-board open`
 * frontier, after the related leads and before `end_task`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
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

const openWork = (): string[] =>
  renderRootBrief({
    target: TARGET,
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
  it('the Root brief carries the two open-work lines', () => {
    const lines = openWork()
    assert.equal(lines.length, 2)
    assert.match(
      lines[0]!,
      /^Open work: kovo-board open lists every row with work left and who holds it \(open, held_by_you, held_by:<worker>\)/,
    )
  })

  it('every prover brief ends on the open rows, and an auditor is never sent to claim one', () => {
    const covered =
      'Area covered: `kovo-board open` lists the operations with proofs left and who holds each; ' +
      "`kovo-board claim 'METHOD /path'` takes an open one and gives back the one you were on."
    for (const line of [workerDutyLine('prover'), FORKED_PROVER_LINE])
      assert.ok(line.endsWith(` ${covered}`), line.slice(-200))
    for (const text of [workerDutyLine('auditor'), SESSION_STATIC_HEAD.child_auditor])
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
