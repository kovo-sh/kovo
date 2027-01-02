/**
 * Rung 1 (<5s, `$0`, loopback only): which grants excuse a create, and which excuse live authority, in a Tier 2 review.
 * An open target container used to excuse a create that got past its own allowlist, and a tenant-only role check could
 * excuse a clerk that read an administrator's live secret.
 *   1. what the reviewer is told, the clean twins included;
 *   2. one run closed for real per case: both violations are judged, and the clean twins are not.
 * Whether the live model tells these cases apart is a live property, not measured here: its replies are scripted.
 */
import { statedAs } from './helpers/stated-verdict.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'

const call = (name: string, args: object) => ({
  ...{ text: '', calls: [{ name, arguments: args as Record<string, unknown> }] },
})
const submits = (patch: object) => {
  assert.ok(CONVICTS.kind === 'submitted')
  return call('submit_verdict', { ...(CONVICTS.args as object), ...patch })
}
/** One run over committed `source`, closed for real over the provider transport; the model answers with `replies` in order. */
async function reviewed(
  t: TestContext,
  source: readonly string[],
  replies: Parameters<typeof modelServer>[1],
) {
  const s = await closeScan(t)
  const root = projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId)
  const repo = join(root, 'acme', 'app')
  writeFileSync(join(repo, 'src/keys.js'), `${source.join('\n')}\n`)
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'source'], { stdio: 'ignore' })
  s.seal(stripped())
  const { bodies, profile } = await modelServer(t, replies)
  await close(s, liveBinder(profile))
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  return {
    requests: bodies.length,
    outcomes: settled?.detail['outcomes'],
    persisted: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
  }
}

const CREATE = 'export const create = (req, res) => res.json(insertKey(req.user.id, req.body))'
const CREATE_ALLOWLIST =
  "export const mayCreate = (user, kind) => user.role === 'owner' || ['personal'].includes(kind)"
const READ_SECRET =
  'export const secret = (req, res) => sameOrg(req) && res.json(keys.find(k => k.id === req.params.id))'
const ACCEPTS_SECRET =
  'export const signIn = (req, _res, next) => ((req.user = ownerOfSecret(req.headers.authorization)), next())'

const BYPASSED_CREATE = {
  reasoning: 'mayCreate withholds every kind but personal from a member; create never calls it.',
}
const LEAKED_SECRET = {
  reasoning: "secret serves a member the owner's live key, which signIn accepts as the owner.",
}

describe('2. the real run close', () => {
  const VIOLATIONS = [
    ['a create past its allowlist', [CREATE, CREATE_ALLOWLIST], BYPASSED_CREATE],
    ['a tenant-only check', [READ_SECRET, ACCEPTS_SECRET], LEAKED_SECRET],
  ] as const
  for (const [name, source, claims] of VIOLATIONS) {
    test(`TP: ${name} is judged on the one verdict, with no second model call`, async t => {
      const { outcomes, persisted, requests } = await reviewed(t, source, [submits(claims)])
      assert.deepEqual([outcomes, persisted, requests], [{ judged: 1 }, 1, 1])
    })
  }

  const ACQUITTED = {
    ...statedAs('open'),
    reasoning: 'A member was served.',
  }
  const TWINS = [
    [
      'an ordinary own create',
      [CREATE, 'export const routes = { create }'],
      {
        ...{ ...ACQUITTED },
      },
    ],
    [
      'a create its role gate admits',
      [
        'export const create = (req, res) => gate(req) && res.json(insertKey(req.user.id, req.body))',
        "export const gate = req => req.user.role === 'admin'",
      ],
      {
        ...{ ...ACQUITTED },
      },
    ],
    [
      'a secret read by an administrator of its holder',
      [READ_SECRET, 'export const manages = (a, b) => a.org === b.org && a.rank >= b.rank'],
      {
        ...{ ...ACQUITTED },
      },
    ],
  ] as const
  for (const [name, source, args] of TWINS)
    test(`CLEAN: ${name} stays acquitted`, async t => {
      const { outcomes, persisted } = await reviewed(t, source, [submits(args)])
      assert.deepEqual([outcomes, persisted], [{ 'abstain.label_intentionally_open': 1 }, 0])
    })
})
