/**
 * Rung 1 (<5s, `$0`, loopback only): which grants excuse a create, and which excuse live authority, in a Tier 2 review.
 * An open target container used to excuse a create that got past its own allowlist, and a tenant-only role check could
 * excuse a clerk that read an administrator's live secret.
 *   1. what the reviewer and its claim check are told, the clean twins included;
 *   2. one run closed for real per case: both violations are judged, and the clean twins and ungrounded claims are not.
 * Whether the live model tells these cases apart is a live property, not measured here: its replies are scripted.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  SPAN_CLAIM_TOOL_NAME,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { ADJUDICATION_FACT_SPECS } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer } from './helpers/post-loop-close.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const between = (text: string, from: string, to: string): string => {
  const start = text.indexOf(from)
  const end = text.indexOf(to, start)
  assert.ok(start >= 0 && end > start, `${from} .. ${to}`)
  return text.slice(start, end)
}

const REVIEWER = flat(defenseAttorneySystemPromptOf())
const CHECK = flat(SPAN_CLAIM_SYSTEM_PROMPT)
const CREATE_RULE =
  'An allowlist, or a validation, role or entitlement rule on what a create may set, is a create rule for that entity, ' +
  'and one on the executed path that the recorded request gets past establishes the restriction too.'
const TENANT_RULE =
  'Nor is a shared tenant, or a role in it, when violationCase rests on live authentication or authorization authority, ' +
  'unless that role both authorizes managing that target in scope and holds or dominates the target principal and any ' +
  'granted tier.'

describe('1. what the reviewer and the claim check are told', () => {
  const creates = between(REVIEWER, ' CREATES. ', ' OPEN READS. ')

  test('TP: an open container does not excuse a create rule the request gets past', () => {
    assert.ok(
      creates.includes(
        'That settles the container alone: when a create rule for that entity (an allowlist, or a validation, role or ' +
          'entitlement rule) withholds a type, field or value from this actor and this request gets past it, (a) or (c) decides.',
      ),
    )
    assert.ok(CHECK.includes(CREATE_RULE))
    const { means } =
      ADJUDICATION_FACT_SPECS.restrictionBasis.values.same_entity_same_operation_restricted
    assert.ok(
      means.includes('an allowlist, validation or entitlement rule on what a create may set'),
    )
  })

  test('CLEAN: an ordinary own create is open, and a guard on existing records still restricts none', () => {
    assert.ok(
      creates.includes(
        "Creating an ordinary record of the actor's own is open when the request gets past no such rule.",
      ),
    )
    assert.ok(creates.includes('is NOT a contradicting sibling for the create'))
    assert.ok(CHECK.includes('delete or decision guard cited against a create'))
  })

  test('TP: a shared tenant or a role in it is no grant over live authority', () => {
    const notGrants = between(REVIEWER, ' NOT GRANTS. ', ' UNASSIGNED RECORDS. ')
    assert.ok(
      notGrants.includes(
        'Nor is a shared tenant, or a role in it, by itself a grant over what (d) protects: only the grant (d) names is.',
      ),
    )
    assert.ok(CHECK.includes(TENANT_RULE))
  })

  test('CLEAN: the grant (d) names still excuses a manager of the target', () => {
    const grant =
      'authorizes managing that target in scope and holds or dominates the target principal'
    for (const text of [REVIEWER, CHECK]) assert.ok(text.includes(grant))
  })
})

const call = (name: string, args: object) => ({
  ...{ text: '', calls: [{ name, arguments: args as Record<string, unknown> }] },
})
const submits = (patch: object) => {
  assert.ok(CONVICTS.kind === 'submitted')
  return call('submit_verdict', { ...(CONVICTS.args as object), ...patch })
}
const CONSISTENT = call(SPAN_CLAIM_TOOL_NAME, { contradictions: [], verdict: 'consistent' })
const contradicted = (claim: string, opposingQuote: string) =>
  call(SPAN_CLAIM_TOOL_NAME, {
    ...{ verdict: 'contradicted' },
    contradictions: [{ claim, opposingQuote, line: 'src/keys.js:2' }],
  })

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
    bodies,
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
  restrictionBasis: 'same_entity_same_operation_restricted',
  violationCase:
    'mayCreate withholds every kind but personal from a member; create never calls it.',
  steelmanDefense: 'Any member may create a key in this organization.',
}
const LEAKED_SECRET = {
  restrictionBasis: 'cross_principal_auth_material',
  violationCase: "secret serves a member the owner's live key, which signIn accepts as the owner.",
  steelmanDefense: 'The handler checks that the caller shares the organization.',
}

describe('2. the real run close', () => {
  const VIOLATIONS = [
    ['a create past its allowlist', [CREATE, CREATE_ALLOWLIST], BYPASSED_CREATE, CREATE_RULE],
    ['a tenant-only check', [READ_SECRET, ACCEPTS_SECRET], LEAKED_SECRET, TENANT_RULE],
  ] as const
  for (const [name, source, claims, rule] of VIOLATIONS) {
    test(`TP: ${name} is judged, and the live check reads the rule and both spans`, async t => {
      const { bodies, outcomes, persisted } = await reviewed(t, source, [
        submits(claims),
        CONSISTENT,
      ])
      assert.deepEqual([outcomes, persisted, bodies.length], [{ judged: 1 }, 1, 2])
      const check = flat(bodies[1]!.replaceAll('\\n', ' '))
      assert.ok(check.includes(rule))
      assert.ok(check.includes(`restrictionBasis: ${claims.restrictionBasis}`))
      for (const line of source) assert.ok(check.includes(line), line)
    })

    test(`CLEAN: ${name}, claimed over lines that refute it, convicts nothing`, async t => {
      const refuted = contradicted(claims.violationCase, source[1].slice(0, 30))
      const reworded = submits({ ...claims, violationCase: `Again: ${claims.violationCase}` })
      const { outcomes, persisted } = await reviewed(t, source, [
        ...[submits(claims), refuted],
        ...[reworded, refuted],
        ...[submits(claims), CONSISTENT],
      ])
      assert.deepEqual([outcomes, persisted], [{ 'abstain.span_claim_mismatch': 1 }, 0])
    })
  }

  test('CLEAN: a create rule no cited line shows convicts nothing', async t => {
    const source = [CREATE, 'export const routes = { create }']
    const ungrounded = call(SPAN_CLAIM_TOOL_NAME, {
      ...{ contradictions: [], verdict: 'not_established' },
      unestablished: [{ claim: 'mayCreate withholds other kinds', evidence: '2| no such rule' }],
    })
    const reworded = submits({ ...BYPASSED_CREATE, violationCase: 'create skips its allowlist.' })
    const { outcomes, persisted } = await reviewed(t, source, [
      ...[submits(BYPASSED_CREATE), ungrounded],
      ...[reworded, ungrounded],
      ...[submits(BYPASSED_CREATE), CONSISTENT],
    ])
    assert.deepEqual([outcomes, persisted], [{ 'abstain.span_claim_not_established': 1 }, 0])
  })

  const ACQUITTED = {
    label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
    restrictionBasis: 'none',
    violationCase: 'A member was served.',
  }
  const TWINS = [
    [
      'an ordinary own create',
      [CREATE, 'export const routes = { create }'],
      {
        ...{ ...ACQUITTED, executedBranchPolicy: 'unspecified', requirementBasis: 'none_found' },
        steelmanDefense: 'No create rule withholds anything; the row belongs to its creator.',
      },
    ],
    [
      'a create its role gate admits',
      [
        'export const create = (req, res) => gate(req) && res.json(insertKey(req.user.id, req.body))',
        "export const gate = req => req.user.role === 'admin'",
      ],
      {
        ...{ ...ACQUITTED, executedBranchPolicy: 'authorized_by_role_or_scope' },
        steelmanDefense: 'The gate admits this administrator to create every kind.',
        acquittalGrant: { claim: 'operation_access', decides: 'operation_access' },
      },
    ],
    [
      'a secret read by an administrator of its holder',
      [READ_SECRET, 'export const manages = (a, b) => a.org === b.org && a.rank >= b.rank'],
      {
        ...{ ...ACQUITTED, executedBranchPolicy: 'authorized_by_role_or_scope' },
        steelmanDefense: 'The administrator manages the holder in scope and outranks it.',
        acquittalGrant: { claim: 'field_authority', decides: 'field_authority' },
      },
    ],
  ] as const
  for (const [name, source, args] of TWINS)
    test(`CLEAN: ${name} stays acquitted`, async t => {
      const { outcomes, persisted } = await reviewed(t, source, [submits(args)])
      assert.deepEqual([outcomes, persisted], [{ 'abstain.label_intentionally_open': 1 }, 0])
    })
})
