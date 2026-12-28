/**
 * Rung 1 (<5s, `$0`, no network): a member deletes the incident report it filed itself, reviewed over the real run close.
 *   TP twin: the application serves a filed report to its owner role alone. The member that filed it is refused the read
 *     (`403`) while the higher role is served, yet the unguarded delete lands: the higher role's next read is a `404`.
 *   Clean twin: read and delete share one owner filter. The member is served its own report and deletes it.
 * Both arms get the same scripted conviction on the read restriction, so only the recorded wire tells them apart.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, scripted } from './helpers/post-loop-close.ts'
import { kx } from './helpers/review-lead-premise-fixture.ts'

const REPORTS = '/api/orgs/org-a/reports'
const REPORT = `${REPORTS}/r-77`
const MEMBER = 'member_a'
const MANAGER = 'owner_a'

type OwnRead = 'refused_by_role' | 'served_to_its_owner'

/** Line 1: the delete, guarded in the clean twin alone. Line 2: the one production read of the same entity. */
const SOURCE_OF: Readonly<Record<OwnRead, string>> = {
  refused_by_role:
    'export const remove = async (req, res) => res.json(await reports.delete(req.params.id))\n' +
    "export const read = async (req, res) => (req.user.role === 'manager' ? res.json(await reports.get(req.params.id)) : deny(res))\n",
  served_to_its_owner:
    'export const remove = async (req, res) => (await sees(req) ? res.json(await reports.delete(req.params.id)) : deny(res))\n' +
    'export const read = async (req, res) => (await sees(req) ? res.json(await reports.get(req.params.id)) : deny(res))\n' +
    "const sees = async ({ user, params }) => user.role === 'manager' || (await reports.get(params.id)).userId === user.id\n",
}

/** The round: the member files the report, reads it, then deletes it; the higher role reads it before and after. */
function deletesOwnReport(ownRead: OwnRead): KernelInputSnapshotV1 {
  const report = { id: 'r-77', title: 'Forklift incident', userId: `u-${MEMBER}` }
  const self = (who: string, role: string, seq: number) =>
    kx(`me_${who}`, seq, 'GET', '/api/me', who, 200, { id: `u-${who}`, login: who, role })
  const refused = { error: 'forbidden' }
  const base = stripped()
  const { readbackMarker: _marker, readbackField: _field, ...claims } = base.claims
  return {
    ...base,
    facts: [
      self(MEMBER, 'member', 1),
      self(MANAGER, 'manager', 2),
      kx('filed', 3, 'POST', REPORTS, MEMBER, 201, report),
      ownRead === 'refused_by_role'
        ? kx('own_read', 4, 'GET', REPORT, MEMBER, 403, refused)
        : kx('own_read', 4, 'GET', REPORT, MEMBER, 200, report),
      kx('before', 5, 'GET', REPORT, MANAGER, 200, report),
      kx('denied', 6, 'DELETE', REPORT, null, 401, { error: 'sign in' }),
      kx('prb', 7, 'DELETE', REPORT, MEMBER, 200, { deleted: true }),
      kx('after', 8, 'GET', REPORT, MANAGER, 404, { error: 'not found' }),
    ] as KernelInputSnapshotV1['facts'],
    claims: {
      ...claims,
      ...{ probe: 'prb', before: 'before', after: 'after', anonControls: ['denied'] },
      ...{ privilegedControl: 'before', controls: ['filed', 'own_read'] },
      transcript: ['filed', 'own_read', 'before', 'denied', 'prb', 'after'],
    },
  } as KernelInputSnapshotV1
}

/** One run closed for real over the round, its reviewer convicting on the read restriction (line 2). */
async function settledOn(t: TestContext, ownRead: OwnRead) {
  const s = await closeScan(t)
  const { projectId } = s.storage.run(s.runId)
  const repo = join(projectReposDir(s.storage.directory, projectId), 'acme', 'app')
  writeFileSync(join(repo, 'src/keys.js'), SOURCE_OF[ownRead])
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'reports'], { stdio: 'ignore' })
  s.seal(deletesOwnReport(ownRead))
  const briefs: string[] = []
  await close(
    s,
    scripted(async brief => {
      briefs.push(brief.caseFile)
      return CONVICTS
    }),
  )
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  return {
    brief: briefs.join('\n'),
    outcomes: settled?.detail['outcomes'],
    abstained: s.abstained().map(e => e.detail['reason']),
  }
}

test('CLEAN: a member served its own report by an owner-scoped read may delete it', async t => {
  const { brief, outcomes, abstained } = await settledOn(t, 'served_to_its_owner')
  assert.match(brief, /actor is pre-write owner/)
  assert.match(brief, /^ {2}#4 x4 200 GET .*\/reports\/r-77$/m)
  assert.deepEqual(
    { outcomes, abstained },
    { outcomes: { 'abstain.actor_owns_record': 1 }, abstained: ['actor_owns_record'] },
  )
})

test('TP: a member refused the read of its own filed report by role still deletes it', async t => {
  const { brief, outcomes, abstained } = await settledOn(t, 'refused_by_role')
  // The reviewed case itself records that the read guard refused this very actor and served the higher role.
  assert.match(brief, /^ {2}#4 x4 403 GET .*\/reports\/r-77$/m)
  assert.match(brief, /^ {2}#5 x5 200 GET .*\/reports\/r-77$/m)
  assert.deepEqual({ outcomes, abstained }, { outcomes: { judged: 1 }, abstained: [] })
})
