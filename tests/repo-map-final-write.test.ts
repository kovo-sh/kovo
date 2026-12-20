/**
 * Turn-0 repo-map wrap-up write guarantee (`repo-map-recon.ts`), hermetic (`$0`, zero live LLM calls):
 *   - a text-only reply after the wrap-up notice is granted ONE final write turn, so the recon's map still publishes
 *     instead of ending `failed.no_file`;
 *   - a final write turn that again leaves no valid file ends the recon fail-closed (no loop);
 *   - every launched recon appends ONE structured run event (`coding_swarm.repo_map.outcome`) with outcome, reason,
 *     routes, distinct admitted files read, turns and wall ms.
 *
 * The recon's injected clock runs SHIFT_MS behind the wall clock the conversation reads, so the wrap-up notice is due
 * on the very first later turn while the real 18s recon wall stays far away (deterministic, no sleeps).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { REPO_MAP_OUTCOME_EVENT } from '../src/server/engine/coding-swarm/repo-map/repo-map-recon.ts'
import type { RepoMapOutcome } from '../src/server/engine/coding-swarm/repo-map/repo-map-types.ts'
import type { SwarmLlmResponse } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { turn0GoodMap } from './helpers/turn0-repo-map-fixtures.ts'
import {
  bashTurn,
  fromList,
  harness,
  type Harness,
  lastUser,
  launch,
  removeTurn0TempDirs,
  scriptedLlm,
  textTurn,
  writeMap,
} from './helpers/turn0-repo-map-harness.ts'

after(removeTurn0TempDirs)

/** 120s of remaining run wall => an 18s recon wall with a 6.3s wrap-up window; 15s of skew puts the notice due now. */
const SHIFT_MS = 15_000
const RUN_WALL_MS = 120_000

function launchNearWrapUp(h: Harness, turns: readonly SwarmLlmResponse[]): Promise<RepoMapOutcome> {
  const now = () => Date.now() - SHIFT_MS
  return launch(h, scriptedLlm(h, fromList(turns)), { now, deadlineMs: now() + RUN_WALL_MS })
}

const WRAP_UP = /^\[host notice\] wall=\d+s\/18s remaining/
const FINAL_WRITE =
  /^\[host notice\] \/kovo-scratch\/repo-map\.json does not exist\. Final write turn/

describe('Turn-0 repo map: wrap-up final write turn', () => {
  test('a text-only reply after the wrap-up notice gets one final write turn and the map publishes', async () => {
    const h = harness()
    const [a = '', b = ''] = readFileSync(join(h.plane, 'repo-files.txt'), 'utf8').split('\n')
    const doc = turn0GoodMap('ruby-rails', 'ruby-rails/') as { routes: unknown[] }
    const o = await launchNearWrapUp(h, [
      bashTurn(`sed -n 1,3p /repos/${a} && cat /repos/${b} /repos/${a}`),
      textTurn('I mapped the routes.'),
      bashTurn(writeMap(doc)),
      textTurn('written'),
    ])
    assert.equal(o.kind, 'published', JSON.stringify(o))
    assert.equal(o.artifact.routes.length, doc.routes.length)
    assert.match(lastUser(h.requests[1]!), WRAP_UP)
    assert.match(lastUser(h.requests[2]!), FINAL_WRITE)
    assert.equal(h.counts.get('repo_map.final_write_retry.no_file'), 1)
    assert.equal(h.counts.get('repo_map.settle_retry.no_file'), undefined)
    assert.equal(h.counts.get('repo_map.outcome.published'), 1)
    assert.equal(h.events.length, 1)
    const [e] = h.events
    assert.equal(e!.kind, REPO_MAP_OUTCOME_EVENT)
    assert.equal(e!.message, `Turn-0 repo map published (${doc.routes.length} routes).`)
    const { wallMs, ...facts } = e!.detail
    assert.deepEqual(facts, {
      outcome: 'published',
      routes: doc.routes.length,
      highValue: o.artifact.highValue.length,
      refsDropped: 0,
      filesRead: 2, // distinct admitted files the recon's shell read
      turns: 4,
    })
    assert.ok(typeof wallMs === 'number' && wallMs >= 0)
  })

  test('a final write turn that still leaves no file ends the recon fail-closed with a failure event', async () => {
    const h = harness()
    const o = await launchNearWrapUp(h, [
      bashTurn('true'),
      textTurn('I mapped the routes.'),
      textTurn('Done, see above.'),
    ])
    const detail = '/kovo-scratch/repo-map.json does not exist'
    assert.deepEqual(o, { kind: 'failed', reason: 'no_file', detail })
    assert.equal(h.requests.length, 3, 'one final write turn, never a loop')
    assert.match(lastUser(h.requests[1]!), WRAP_UP)
    assert.match(lastUser(h.requests[2]!), FINAL_WRITE)
    assert.equal(h.counts.get('repo_map.final_write_retry.no_file'), 1)
    assert.equal(h.counts.get('repo_map.outcome.failed.no_file'), 1)
    assert.equal(h.events.length, 1)
    const { wallMs, ...facts } = h.events[0]!.detail
    assert.equal(h.events[0]!.message, 'Turn-0 repo map failed (no_file).')
    assert.deepEqual(facts, {
      outcome: 'failed',
      reason: 'no_file',
      detail,
      routes: 0,
      filesRead: 0,
      turns: 3,
    })
    assert.ok(typeof wallMs === 'number' && wallMs >= 0)
  })

  test('a final write turn that writes a malformed file ends the recon at its next reply (no second grant)', async () => {
    const h = harness()
    const o = await launchNearWrapUp(h, [
      bashTurn('true'),
      textTurn('I mapped the routes.'),
      bashTurn(writeMap('{"schema": "kovo-repo-map/v1", "routes": [')),
      textTurn('written'),
    ])
    assert.equal(o.kind, 'failed')
    assert.equal(o.kind === 'failed' ? o.reason : null, 'malformed')
    assert.equal(h.requests.length, 4)
    assert.equal(h.counts.get('repo_map.final_write_retry.no_file'), 1)
    assert.equal(h.counts.get('repo_map.final_write_retry.malformed'), undefined)
    assert.equal(h.events[0]!.detail.reason, 'malformed')
  })
})
