/**
 * The cases of `tests/merge-train-ticket-closed-during-landing-*.test.ts`, one file per landing path.
 *
 * One rule for "this ticket is being landed" (infra-6ac4d73ebb, infra-59d6a441c9), for force-land and for merge-batch:
 * the queue lock is free while the push runs, and the ticket is noted as being landed, so a drop, a hold or a new head
 * of that branch is refused with the reason instead of being accepted and then ignored. Other tickets change as usual.
 * A landing process that died leaves no lasting note.
 * One rule for "this branch is held" too: a standing hold stops each path before its push, and a hold the sweep would
 * expire stops none.
 *
 * Real: the spawned force-land verb and merge-batch, their push into a bare origin, the queue file and its lock.
 */
import assert from 'node:assert/strict'
import { type TestContext, test } from 'node:test'
import { dropBranch, enqueueBranch, withQueue } from '../../scripts/lib/merge-train-queue-store.mts'
import { markLanded } from '../../scripts/lib/merge-train-settlement.mts'
import { type LandingPath, NEW_HEAD, OTHER, landingRig } from './force-land-during-push.ts'
import { withoutPrivateSources } from './private-sources.ts'
import { FORCE_LAND_BRANCH as BRANCH } from './force-land-in-process.ts'

const REFUSED = /agents\/tool is being landed at [0-9a-f]{12} by pid \d+ since \S+/

const UNLANDED: Record<LandingPath, string> = {
  force_land: 'failed',
  batch: 'in_flight',
  fast_lane: 'queued',
}

/** The landing process killed inside its push; the note it left is on disk, and no reader takes it for a live one. */
function killed(t: TestContext, path: LandingPath, when: 'pre-receive' | 'post-receive') {
  const s = landingRig(t, path)
  const before = s.ticketOf(BRANCH)
  const revive = s.dieDuringPush(when)
  const dead = s.land()
  assert.equal(dead.signal, 'SIGKILL', dead.stderr)
  revive()
  const left = s.stored()
  assert.deepEqual([left.state, left.landingBy?.sha], ['in_flight', s.sha])
  assert.deepEqual(s.ticketOf(BRANCH), before, 'read as it stood before the landing')
  assert.equal(before?.state, UNLANDED[path])
  return s
}

const HOUR_MS = 3_600_000
/** An operator hold on the rig's branch, set `ageH` hours ago, waiting for a branch nobody queued or works on. */
function holdSince(file: string, ageH: number) {
  const at = new Date(Date.now() - ageH * HOUR_MS).toISOString()
  withQueue(file, q => {
    q.holds = [{ branch: BRANCH, untilLanded: 'agents/never-queued', reason: 'wait', at }]
  })
}

/** Every case on one landing path. */
export function closedTicketCases(path: LandingPath): void {
  test(`${path}: a drop, a hold and a new head during the push are refused, and the landing is recorded`, t => {
    const s = landingRig(t, path)
    s.askDuringPush()
    const r = s.land()
    assert.equal(r.status, 0, r.stderr + r.stdout)
    assert.equal(s.originMain(), s.sha, 'the push reached origin')
    const e = s.ticketOf(BRANCH)
    assert.deepEqual([e?.state, e?.status, e?.landedSha], ['landed', 'MERGED', s.sha])
    const asked = s.during()
    assert.equal(asked.lock, 'free', 'no lock is held across the push')
    assert.equal(asked.drop.code, 75, asked.drop.err)
    assert.match(asked.drop.err, REFUSED)
    assert.doesNotMatch(asked.drop.err, /DROPPED/)
    for (const answer of [asked.hold, asked.enqueue]) {
      assert.match(answer, /^refused: /)
      assert.match(answer, REFUSED)
    }
    assert.equal(asked.dropUnrelated, '1', 'another ticket is never blocked')
    assert.equal(s.ticketOf(OTHER)?.state, 'superseded')
    assert.equal(s.stored().landingBy, undefined)
    // The refusal ends with the landing: the same new head is admitted now.
    const again = enqueueBranch(
      { branch: BRANCH, sha: NEW_HEAD },
      { file: s.queueFile, env: withoutPrivateSources() },
    )
    assert.deepEqual([again.enqueued, again.state], [true, 'queued'])
  })

  test(`${path}: an owner killed before its push blocks nothing, and the ticket still lands`, t => {
    const s = killed(t, path, 'pre-receive')
    assert.equal(s.originMain(), s.base)
    const again = s.land()
    assert.equal(again.status, 0, again.stderr)
    assert.equal(s.originMain(), s.sha)
    assert.deepEqual([s.stored().state, s.stored().landedSha], ['landed', s.sha])
  })

  test(`${path}: a drop after an owner died before its push is taken`, t => {
    const s = killed(t, path, 'pre-receive')
    assert.equal(dropBranch(BRANCH, 'obsolete', s.queueFile), 1)
    assert.deepEqual([s.stored().state, s.stored().status], ['superseded', 'DROPPED'])
    assert.equal(s.stored().landingBy, undefined)
  })

  test(`${path}: an owner killed after its push is recorded landed, never landed twice`, t => {
    const s = killed(t, path, 'post-receive')
    const tip = s.originMain()
    assert.equal(tip, s.sha, 'origin has the landing')
    s.git(s.repo, 'pull', '-q', '--ff-only', 'origin', 'main')
    if (path === 'force_land') {
      const again = s.land()
      assert.equal(again.status, 0, again.stderr)
      assert.match(again.stderr, /FORCE_LAND_RECONCILED branch=agents\/tool/)
      assert.doesNotMatch(again.stderr, /FORCE_LANDED|LANDING_PUSHED/)
    } else assert.equal(markLanded(BRANCH, s.sha, { file: s.queueFile, landedSha: tip }), true) // the parent's settle
    assert.deepEqual([s.stored().state, s.stored().landedSha], ['landed', tip])
    assert.equal(s.stored().landingBy, undefined)
    assert.equal(s.originMain(), tip)
  })

  test(`${path}: a standing hold stops the landing before its push`, t => {
    const s = landingRig(t, path)
    holdSince(s.queueFile, 1)
    const before = s.stored()
    const r = s.land()
    assert.equal(r.status, 1, r.stderr + r.stdout)
    assert.match(r.stderr, /HELD branch=agents\/tool until-landed=agents\/never-queued/)
    assert.equal(s.originMain(), s.base, 'nothing was pushed')
    assert.deepEqual(s.stored(), before, 'the ticket is left as it was')
  })

  test(`${path}: a hold the sweep would expire stops no landing`, t => {
    const s = landingRig(t, path)
    holdSince(s.queueFile, 73)
    const r = s.land()
    assert.equal(r.status, 0, r.stderr + r.stdout)
    assert.equal(s.originMain(), s.sha)
    assert.equal(s.stored().state, 'landed')
  })
}
