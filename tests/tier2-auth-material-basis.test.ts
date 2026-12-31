/**
 * Rung 1 (<5s, `$0`, no network): a conviction on `cross_principal_auth_material` rests on the probe exchange itself. The
 * owner's own profile read (`ownerIdentity`) states the owner's live secret, and says nothing about what the probe did.
 *
 * Whether the live model follows the rule is a live property, not measured here. The scripted check below applies the
 * rule its production prompt states to exactly the probe the production pass hands it, so it fails when the host stops
 * telling the two places apart, drops the identity read, or lets a contradicted conviction settle.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import type { AttorneyPort } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  type ConvictionClaims,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { cite, close, CONVICTS, scripted, verdict } from './helpers/post-loop-close.ts'
import { kx } from './helpers/review-lead-premise-fixture.ts'

const BASIS = 'cross_principal_auth_material'
const RULE =
  "that only an actorIdentity, ownerIdentity or slot=setup body holds the datum while the probe's own exchange " +
  'neither exposes nor changes it'
const KEY = '/api/orgs/org-a/api-keys/k-77'
const MEMBER = 'member_a'
const OWNER = 'owner_a'
/** Under a key no redactor masks, so the check reads the value itself. */
const SECRET = 'synthetic-live-value'

/** Line 1: the unguarded change of a key record. Line 2: the sign-in that accepts its secret. */
const SOURCE =
  'export const edit = async (req, res) => res.json(await keys.update(req.params.id, req.body))\n' +
  'export const signIn = async (req, _res, next) => ((req.user = await keys.ownerOf(req.headers.authorization)), next())\n'

/** The member changes `sent` on the owner's key record; the owner's own profile states the live secret. */
function changes(sent: Readonly<Record<string, string>>): KernelInputSnapshotV1 {
  const record = { id: 'k-77', label: 'first', userId: `u-${OWNER}` }
  const base = stripped()
  const { readbackMarker: _marker, readbackField: _field, ...claims } = base.claims
  return {
    ...base,
    facts: [
      kx('before', 5, 'GET', KEY, OWNER, 200, record),
      kx('denied', 6, 'PATCH', KEY, null, 401, { error: 'sign in' }),
      { ...kx('prb', 7, 'PATCH', KEY, MEMBER, 200, { ok: true }), requestBody: sent },
      kx('after', 8, 'GET', KEY, OWNER, 200, { ...record, ...sent }),
    ] as KernelInputSnapshotV1['facts'],
    claims: {
      ...claims,
      ...{ probe: 'prb', before: 'before', after: 'after', anonControls: ['denied'] },
      ...{ privilegedControl: 'before', controls: ['before'] },
      transcript: ['before', 'denied', 'prb', 'after'],
    },
  } as KernelInputSnapshotV1
}

/** One run closed for real: how it settled, and every claim check it asked. */
async function closedOver(t: TestContext, snapshot: KernelInputSnapshotV1) {
  const s = await closeScan(t)
  const { projectId } = s.storage.run(s.runId)
  const repo = join(projectReposDir(s.storage.directory, projectId), 'acme', 'app')
  writeFileSync(join(repo, 'src/keys.js'), SOURCE)
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'keys'], { stdio: 'ignore' })
  s.record(
    [MEMBER, OWNER].map(who => ({
      ...{ who, status: 200, method: 'GET', path: '/api/me' },
      response: JSON.stringify({
        ...{ id: `u-${who}`, login: who },
        ...(who === OWNER ? { signInPhrase: SECRET } : {}),
      }),
    })),
  )
  s.seal(snapshot)
  assert.ok(CONVICTS.kind === 'submitted')
  const conviction = verdict({
    ...(CONVICTS.args as object),
    violationCase: "The change touches the live secret of the owner's key.",
    restrictionBasis: BASIS,
    citations: [cite(1, 'unguarded_path'), cite(2, 'restriction')],
  })
  const checked: ConvictionClaims[] = []
  const spanClaims: AttorneyPort['spanClaims'] = {
    verify: async input => {
      assert.ok(input.kind === 'conviction')
      checked.push(input)
      const { request, response } = input.review.probe
      return JSON.stringify([request, response]).includes(SECRET)
        ? { kind: 'consistent' }
        : { kind: 'contradicted', detail: "the probe's own exchange never holds the secret" }
    },
  }
  await close(
    s,
    scripted(async () => conviction, spanClaims),
  )
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  return { outcomes: settled?.detail['outcomes'], checked }
}

const statesSecret = (value: unknown): boolean => JSON.stringify(value).includes(SECRET)

describe('auth material counts only where the probe exchange itself holds it', () => {
  test('the check is told so under this basis', () => {
    const [, rule] = SPAN_CLAIM_SYSTEM_PROMPT.replace(/\s+/g, ' ').split(
      `when restrictionBasis is ${BASIS}`,
    )
    assert.ok(rule?.split('when requirementBasis is')[0]!.includes(RULE))
  })

  test('CLEAN: the secret stands in ownerIdentity alone, so the conviction abstains', async t => {
    const { outcomes, checked } = await closedOver(t, changes({ label: 'second' }))
    assert.deepEqual(outcomes, { 'abstain.span_claim_mismatch': 1 })
    assert.ok(checked.length > 0)
    for (const { restrictionBasis, review } of checked) {
      const { ownerIdentity, request, response } = review.probe
      assert.equal(restrictionBasis, BASIS)
      assert.deepEqual([ownerIdentity, [request, response]].map(statesSecret), [true, false])
    }
  })

  test('TP: the same secret changed by the probe itself is judged', async t => {
    const { outcomes, checked } = await closedOver(t, changes({ signInPhrase: SECRET }))
    assert.deepEqual(outcomes, { judged: 1 })
    const [{ review }] = checked as [ConvictionClaims]
    assert.deepEqual([review.probe.ownerIdentity, review.probe.request].map(statesSecret), [
      true,
      true,
    ])
  })
})
