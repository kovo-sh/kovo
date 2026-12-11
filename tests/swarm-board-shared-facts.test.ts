/**
 * Cross-worker shared facts on the run's `SwarmBoard` (`kovo-board fact`, <1s, hermetic):
 *   - the fact plane is REQUIRED: `postFact` throws until it is bound (fail closed) and a second binding throws;
 *   - Kovo-held values are exact-value scrubbed before the fact lands in memory (siblings + mirror see placeholders);
 *   - exact-text dedup (a repeat is a counted no-op), sibling delivery (never the poster, never a `lead`);
 *   - `SharedFactMirror` holds pre-plane facts and writes `shared-facts.jsonl` in post order with full `redact()`;
 *   - the shared-plane README documents the file.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  renderSharedPlaneReadme,
  SHARED_FACTS_FILE,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { SharedFactMirror } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import {
  buildBoardVaultScrubber,
  renderSwarmBoardEvent,
  SwarmBoard,
} from '../src/server/engine/coding-swarm/swarm-board.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/worker-activity.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const VAULT = [{ value: 'hunter2-persona-pass', placeholder: '[persona:alice:secret]' }]

describe('SwarmBoard shared facts', () => {
  it('fails closed until the fact plane is bound; binds exactly once', () => {
    const b = new SwarmBoard(() => undefined)
    assert.throws(() => b.postFact('w1', 'x'), /no vault scrubber bound/)
    assert.equal(b.head, 0, 'nothing reached the board')
    const plane = { scrubber: buildBoardVaultScrubber([]), count: () => {}, mirror: () => {} }
    b.bindFactPlane(plane)
    assert.throws(() => b.bindFactPlane(plane), /already bound/)
    b.dispose()
  })

  it('exact-scrubs vault values, dedups exact text and delivers to siblings only', () => {
    const { board: b, mirrored, counters } = factBoundBoard({ secrets: VAULT })
    assert.equal(counters.get('board.vault_scrubber_exact_values'), 1)
    const posted = runKovoBoardCommand(
      b,
      'w1',
      ['fact', 'login', 'uses', 'hunter2-persona-pass'],
      undefined,
    )
    assert.equal(posted.exitCode, 0, posted.text)
    assert.match(posted.text, /^posted fact #1 .*shared-facts\.jsonl/)
    const again = runKovoBoardCommand(
      b,
      'w1',
      ['fact', 'login uses hunter2-persona-pass'],
      undefined,
    )
    assert.match(again.text, /already on the board/)
    assert.equal(counters.get('board.fact_duplicate'), 1)
    assert.equal(counters.get('board.fact_posted'), 1)
    const line = '#1 fact (w1) login uses [persona:alice:secret]'
    assert.deepEqual(b.readDeltaSince(0).events.map(renderSwarmBoardEvent), [line])
    assert.deepEqual(mirrored, [
      { seq: 1, workerId: 'w1', text: 'login uses [persona:alice:secret]' },
    ])
    assert.deepEqual(b.readScopedDeltaFor('w2', 0).events.map(renderSwarmBoardEvent), [line])
    assert.equal(counters.get('board.fact_delivered'), 1)
    assert.deepEqual(
      b.readScopedDeltaFor('w1', 0).events,
      [],
      'the poster never re-reads its own fact',
    )
    const [e] = b.readDeltaSince(0).events
    assert.ok(e?.kind === 'note' && e.audience === 'fact', 'a fact is never a lead')
    b.dispose()
  })

  it('mirrors held and live facts to shared-facts.jsonl with full redact()', () => {
    const hostDir = mkdtempSync(join(tmpdir(), 'shared-facts-'))
    try {
      const mirror = new SharedFactMirror(VAULT)
      mirror.append({
        seq: 1,
        workerId: 'w1',
        text: 'early token ghp_abcdefghijklmnopqrstuvwxyz0123456789',
      })
      mirror.bindPlane({ hostDir, mountedAt: hostDir })
      mirror.append({ seq: 2, workerId: 'w2', text: 'pass hunter2-persona-pass' })
      const rows = readFileSync(join(hostDir, SHARED_FACTS_FILE), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as { seq: number; workerId: string; text: string })
      assert.deepEqual(
        rows.map(r => [r.seq, r.workerId]),
        [
          [1, 'w1'],
          [2, 'w2'],
        ],
      )
      assert.ok(!rows[0]!.text.includes('ghp_'), rows[0]!.text)
      assert.ok(!rows[1]!.text.includes('hunter2'), rows[1]!.text)
      mirror.dispose()
    } finally {
      rmSync(hostDir, { recursive: true, force: true })
    }
  })

  it('the shared-plane README documents shared-facts.jsonl', () => {
    assert.ok(renderSharedPlaneReadme().includes(SHARED_FACTS_FILE))
  })
})
