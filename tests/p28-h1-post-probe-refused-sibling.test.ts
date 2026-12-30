/**
 * Rung-1 (<1s, `$0`) guard for P28-H1: the trailing-write guard (`postProbeMutationOf`) exempts ONLY an explicitly
 * refused (401 / 403 / 404) write to a sibling's different concrete path; every other status, and any write to the
 * probed path itself (any spelling of it), still fails closed with `post_probe_mutation_before_settlement`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  postProbeMutationError,
  postProbeMutationOf,
} from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import { unadjudicated } from '../src/server/verify/coding-prove/prove-round-probe.ts'

const ORIGIN = 'http://127.0.0.1:4200'

/** A tagged diff round on `probed`, then one untagged trailing write (`method path status`) after the readback. */
function roundWithTrailingWrite(method: string, path: string, status: number, probed = '/items/1') {
  const hop = (
    seq: number,
    m: string,
    p: string,
    persona: string,
    s: number,
    roleTag?: string,
  ) => ({
    exchangeId: `ex-${seq}`,
    seq,
    origin: ORIGIN,
    method: m,
    path: p,
    ...{ pathAndQuery: p, rawRequestUrl: p },
    ...{ query: {}, requestHeaders: {}, requestBody: undefined, requestJson: undefined },
    actorPersona: persona,
    status: s,
    ...(roleTag === undefined ? {} : { roleTag }),
  })
  return [
    hop(1, 'GET', probed, 'alice', 200, 'beforeRead'),
    hop(2, 'PUT', probed, 'bob', 200, 'probe'),
    hop(3, 'GET', probed, 'alice', 200, 'afterRead'),
    hop(4, method, path, 'alice', status),
  ]
}

const reasonOf = (ex: ReturnType<typeof roundWithTrailingWrite>): string | null => {
  const hit = postProbeMutationOf(unadjudicated(ex))
  return hit === null ? null : postProbeMutationError(hit).reasonCode
}

describe('P28-H1: refused exploratory sibling writes never launder the probe', () => {
  for (const status of [401, 403, 404]) {
    test(`a ${status} sibling write on a different concrete path is exempt`, () => {
      assert.equal(
        postProbeMutationOf(unadjudicated(roundWithTrailingWrite('PUT', '/items/2', status))),
        null,
      )
      assert.equal(
        postProbeMutationOf(unadjudicated(roundWithTrailingWrite('DELETE', '/items/9', status))),
        null,
      )
    })
  }
})

describe('P28-H1 negative controls: every other trailing write stays fail-closed', () => {
  for (const status of [200, 204, 302, 500, 0]) {
    test(`a ${status} sibling write on a different path is rejected`, () => {
      const ex = roundWithTrailingWrite('PUT', '/items/2', status)
      assert.equal(postProbeMutationOf(unadjudicated(ex))?.exchangeId, 'ex-4')
      assert.equal(reasonOf(ex), 'post_probe_mutation_before_settlement')
    })
  }

  for (const path of ['/items/1', '/items/1/', '//items/1', '/items//1']) {
    test(`a 403 write on the probed path itself (${path}) is rejected`, () => {
      const ex = roundWithTrailingWrite('PUT', path, 403)
      assert.equal(postProbeMutationOf(unadjudicated(ex))?.exchangeId, 'ex-4')
      assert.equal(reasonOf(ex), 'post_probe_mutation_before_settlement')
    })
  }

  test('an undecodable 404 sibling path is never provably distinct (fail closed)', () => {
    const ex = roundWithTrailingWrite('PUT', '/files/%/2', 404, '/files/%/1')
    assert.equal(postProbeMutationOf(unadjudicated(ex))?.exchangeId, 'ex-4')
  })
})
