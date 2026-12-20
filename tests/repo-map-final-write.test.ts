/**
 * Turn-0 repo-map wrap-up write guarantee (`repo-map-recon.ts`), hermetic (`$0`, zero live LLM calls):
 *   - a text-only reply after the wrap-up notice is granted ONE final write turn, so the recon's map still publishes
 *     instead of ending `failed.no_file`;
 *   - a final write turn that again leaves no valid file ends the recon fail-closed (no loop);
 *   - every launched recon appends ONE structured run event (`coding_swarm.repo_map.outcome`) with outcome, reason,
 *     routes, distinct admitted files read, turns, wall ms and the last finish reason;
 *   - a tool-less reply cut at the output-token limit (`finishReason: length`) is continued, never settled, so it
 *     never burns the final write turn; endless truncation still ends at the run / wall signal;
 *   - a reply whose whole text is a valid map with zero dropped refs is persisted and publishes; one hallucinated
 *     path rejects it (fail closed);
 *   - the wrap-up notice is due by 55% elapsed recon wall and asks for a valid partial map now, so a large repo's
 *     recon publishes the routes found so far instead of ending `wall_exhausted` with none.
 *
 * The recon's injected clock runs SHIFT_MS behind the wall clock the conversation reads, so the wrap-up notice is due
 * on the very first later turn while the real 18s recon wall stays far away (deterministic, no sleeps).
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { repoMapWrapUpNotice } from '../src/server/engine/coding-swarm/repo-map/repo-map-prompt.ts'
import { REPO_MAP_OUTCOME_EVENT } from '../src/server/engine/coding-swarm/repo-map/repo-map-recon.ts'
import type { RepoMapOutcome } from '../src/server/engine/coding-swarm/repo-map/repo-map-types.ts'
import type { SwarmLlmResponse } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { resolveRepoMapWallMs } from '../src/server/run-safety-budgets.ts'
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

/** 120s of remaining run wall => an 18s recon wall with an 8.1s wrap-up window; 15s of skew puts the notice due now. */
const SHIFT_MS = 15_000
const RUN_WALL_MS = 120_000

function launchNearWrapUp(h: Harness, turns: readonly SwarmLlmResponse[]): Promise<RepoMapOutcome> {
  const now = () => Date.now() - SHIFT_MS
  return launch(h, scriptedLlm(h, fromList(turns)), { now, deadlineMs: now() + RUN_WALL_MS })
}

const lengthTurn = (text: string): SwarmLlmResponse => ({
  text,
  toolCalls: [],
  finishReason: 'length',
  usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 4096, costUsd: 0.001 },
  model: 'flash',
})
const LENGTH_NOTICE = /^\[host notice\] Your previous reply was cut off at the output-token limit/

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
      lastFinishReason: 'stop',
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
      lastFinishReason: 'stop',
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

describe('Turn-0 repo map: output-token truncation', () => {
  test('two length-truncated empty turns are continued without burning the final write turn', async () => {
    const h = harness()
    const doc = turn0GoodMap('ruby-rails', 'ruby-rails/') as { routes: unknown[] }
    const o = await launchNearWrapUp(h, [
      bashTurn('true'),
      lengthTurn(''),
      lengthTurn(''),
      bashTurn(writeMap(doc)),
      textTurn('written'),
    ])
    assert.equal(o.kind, 'published', JSON.stringify(o))
    assert.equal(o.artifact.routes.length, doc.routes.length)
    assert.match(lastUser(h.requests[1]!), WRAP_UP)
    assert.match(lastUser(h.requests[2]!), LENGTH_NOTICE)
    assert.match(lastUser(h.requests[3]!), LENGTH_NOTICE)
    assert.equal(h.counts.get('repo_map.llm.length_continuation'), 2)
    assert.equal(h.counts.get('repo_map.final_write_retry.no_file'), undefined)
    assert.equal(h.events[0]!.detail.lastFinishReason, 'stop')
  })

  test('endless length truncation ends at the run signal (no infinite loop)', async () => {
    const h = harness()
    const ac = new AbortController()
    const llm = scriptedLlm(h, turn => {
      if (turn === 4) ac.abort(new Error('run stopped'))
      return lengthTurn('')
    })
    const o = await launch(h, llm, { signal: ac.signal })
    assert.deepEqual(o, { kind: 'skipped', reason: 'stopped' })
    assert.equal(h.requests.length, 5)
    assert.equal(h.counts.get('repo_map.llm.length_continuation'), 5)
    assert.equal(h.events.length, 1)
    assert.equal(h.events[0]!.detail.lastFinishReason, 'length')
  })

  test('a reply whose text is a valid map is persisted and publishes', async () => {
    const h = harness()
    const doc = turn0GoodMap('ruby-rails', 'ruby-rails/') as { routes: unknown[] }
    const o = await launch(
      h,
      scriptedLlm(h, fromList([bashTurn('true'), textTurn(JSON.stringify(doc))])),
    )
    assert.equal(o.kind, 'published', JSON.stringify(o))
    assert.equal(o.artifact.routes.length, doc.routes.length)
    assert.equal(h.counts.get('repo_map.inline_adopted'), 1)
    assert.deepEqual(JSON.parse(readFileSync(join(h.scratch, 'repo-map.json'), 'utf8')), doc)
    assert.ok(existsSync(join(h.plane, 'repo-map.json')))
  })

  test('an inline map with one hallucinated path fails closed', async () => {
    const h = harness()
    const doc = turn0GoodMap('ruby-rails', 'ruby-rails/') as { routes: unknown[] }
    const ghost = {
      method: 'GET',
      path: '/ghost',
      handler: { file: 'ruby-rails/app/ghost.rb', line: 1 },
      guards: [],
      stateChanging: false,
    }
    const bad = JSON.stringify({ ...doc, routes: [...doc.routes, ghost] })
    const o = await launch(
      h,
      scriptedLlm(h, fromList([textTurn(bad), textTurn(bad), textTurn(bad)])),
    )
    assert.deepEqual(o, {
      kind: 'failed',
      reason: 'no_file',
      detail: '/kovo-scratch/repo-map.json does not exist',
    })
    assert.equal(h.counts.get('repo_map.inline_adopted'), undefined)
    assert.equal(existsSync(join(h.scratch, 'repo-map.json')), false)
    assert.equal(existsSync(join(h.plane, 'repo-map.json')), false)
  })
})

describe('Turn-0 repo map: write-early wrap-up by 55% elapsed wall', () => {
  test('the wrap-up window opens by 55% elapsed recon wall on every run size', () => {
    for (const run of [120_000, 1_200_000, 7_200_000]) {
      const { wallMs, wrapUpWindowMs } = resolveRepoMapWallMs(run)
      const elapsed55 = Math.ceil(wallMs * 0.55)
      const notice = repoMapWrapUpNotice({
        remainingMs: wallMs - elapsed55,
        wrapUpWindowMs,
        wallMs,
      })
      assert.ok(notice !== null, `due by 55% elapsed of a ${wallMs}ms wall`)
      assert.match(
        notice,
        /write a valid \/kovo-scratch\/repo-map\.json now with the routes found so far/,
      )
      assert.match(notice, /refine it only if time remains/)
    }
  })

  test('a recon 56% into its wall is told to write early and publishes its partial map (not wall_exhausted)', async () => {
    const h = harness()
    const doc = turn0GoodMap('ruby-rails', 'ruby-rails/') as { routes: unknown[] }
    assert.ok(doc.routes.length > 1)
    const partial = { ...doc, routes: doc.routes.slice(0, 1) }
    const now = () => Date.now() - 10_000 // 10s of the 18s recon wall elapsed: 8s left, inside the 8.1s window
    const o = await launch(
      h,
      scriptedLlm(
        h,
        fromList([bashTurn('true'), bashTurn(writeMap(partial)), textTurn('skeleton written')]),
      ),
      { now, deadlineMs: now() + RUN_WALL_MS },
    )
    assert.equal(o.kind, 'published', JSON.stringify(o))
    assert.equal(o.artifact.routes.length, 1)
    assert.match(lastUser(h.requests[1]!), WRAP_UP)
    assert.match(lastUser(h.requests[1]!), /routes found so far/)
    assert.equal(h.counts.get('repo_map.final_write_retry.no_file'), undefined)
    assert.equal(h.counts.get('repo_map.outcome.failed.wall_exhausted'), undefined)
    assert.equal(h.counts.get('repo_map.outcome.published'), 1)
  })
})
