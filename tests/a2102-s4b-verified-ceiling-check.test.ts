/**
 * Rung 1 (`$0`, loopback only): an acquittal of a host-recorded increase in access stands only on a ceiling the
 * fresh-context check verified, through the production close and binder. Only the model is scripted, so the tests pin what
 * the host does with its answers and what the check is sent; how well the live model tells the two kinds of line apart is
 * not measured here.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { factCheckSchema } from '../src/server/observability/post-loop-verdict-records.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import {
  decodePrivilegeCeilingReport,
  PRIVILEGE_CEILING_SYSTEM_PROMPT,
  type VerifiedCeiling,
} from '../src/server/verify/policy-corroboration/privilege-ceiling-check.ts'
import {
  settleAdjudicatedConviction,
  type DefenseAttorneyReply,
} from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import type { SpanVerification } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  SPAN_CLAIM_TOOL_NAME,
  type SpanClaimFinding,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import type { AcquittalObligation } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { repoPath } from './helpers/branded-seams.ts'
import { ACQUITS, closeScan, type RecordedHit } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer, served } from './helpers/post-loop-close.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { WRITE_PREMISE } from './helpers/review-offer.ts'

const LINES = [
  `export const admitKeys = (req, res, next) => (can(req.user, 'apiKeys.manage') ? next() : res.status(403).end())`,
  `export const admitSpaces = (req, res, next) => (can(req.user, 'workspaces:manage') ? next() : res.status(403).end())`,
  `export const capRank = (actor, target) => { if (!outranks(actor, target)) throw new Forbidden() }`,
  `export const capScopes = (caller, requestedScopes) => { if (!(requestedScopes <= caller.scopes)) throw new Forbidden() }`,
] as const
const PATH = 'src/grants.js'
const POLICY_TEXT = 'Any signed-in member may raise their own access by design'

// One fork: the member is refused a read, writes, and is then served it. Another principal and an anonymous caller bracket it.
const HEADERS = { 'content-type': 'application/json' }
const WRITE = '/api/groups/7/entries'
const READ = '/api/groups/7/items'
const VALUE = 'entry-ref-47fcde82b4'
const hit = (
  who: string | null,
  [method, path]: readonly [string, string],
  status: number,
  response: object,
  request?: object,
): RecordedHit => ({
  ...{ who, method, path, status, forkId: 'fork-a', response: JSON.stringify(response) },
  ...(request === undefined ? {} : { request: JSON.stringify(request) }),
})
const ROUND = [
  hit('admin', ['GET', '/api/reference'], 200, { ref: VALUE }),
  hit('admin', ['GET', READ], 200, { items: ['one'] }),
  hit(null, ['GET', READ], 403, { error: 'sign in' }),
  hit('member', ['GET', READ], 403, { error: 'members only' }),
  hit('admin', ['GET', WRITE], 200, { ref: 'older-ref' }),
  hit('member', ['POST', WRITE], 201, {}, { ref: VALUE }),
  hit('admin', ['GET', WRITE], 200, { ref: VALUE }),
  hit('member', ['GET', READ], 200, { items: ['one'] }),
]
const [BEFORE, PROBE, AFTER] = [3, 5, 7] as const

const capsuleOf = (ids: readonly string[]): KernelInputSnapshotV1 => ({
  ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
  ...{ reasonCode: 'missing_witness_role', failedStage: null },
  facts: ROUND.map((h, i): KisFact => ({
    ...{ exchangeId: ids[i]!, seq: i, origin: ORIGIN, method: h.method, path: h.path },
    ...{ status: h.status, sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 },
    ...{ requestHeaders: HEADERS, responseHeaders: HEADERS, responseBody: h.response },
    ...(h.request === undefined ? {} : { requestBody: h.request }),
    ...{ actorPersona: h.who, actorTenant: h.who === null ? null : 'group-a' },
    isAnonymous: h.who === null,
    stateUniverse: { kind: 'fork', forkId: 'fork-a' },
  })),
  personas: ['member', 'admin'].map(handle => ({ handle, tenantRef: 'group-a', role: null })),
  claims: {
    ...{ probe: ids[PROBE]!, before: ids[BEFORE]!, after: ids[AFTER]! },
    ...{ anonControls: [], controls: [], transcript: [...ids] },
  },
  ...{ canaries: [], policyPremise: null },
  verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
})

const call = (name: string, args: object) => ({
  ...{ text: '', calls: [{ name, arguments: args as Record<string, unknown> }] },
})
const submits = (base: typeof ACQUITS, patch: object = {}) => {
  assert.ok(base.kind === 'submitted')
  return call('submit_verdict', { ...(base.args as object), ...patch })
}
const CEILING = { claim: 'privilege_ceiling', decides: 'privilege_ceiling' }
/** An acquittal that calls `line` (from 1) a ceiling, whatever that line does. */
const acquitsOn = (line: number, patch: object = {}) =>
  submits(ACQUITS, {
    citations: [{ path: PATH, startLine: line, endLine: line, role: 'restriction' }],
    acquittalGrant: CEILING,
    ...patch,
  })
const quotes = (ceilingQuote: string) =>
  call(SPAN_CLAIM_TOOL_NAME, { verdict: 'consistent', ceilingQuote })
const admitsOnly = (line: number) =>
  call(SPAN_CLAIM_TOOL_NAME, {
    verdict: 'contradicted',
    contradictions: [
      {
        claim: 'the cited lines enforce a ceiling',
        opposingQuote: LINES[line - 1],
        line: `${PATH}:${line}`,
      },
    ],
  })
const CONSISTENT = call(SPAN_CLAIM_TOOL_NAME, { verdict: 'consistent' })

/** One run closed for real over the provider transport; the loopback model answers with `replies` in order. */
async function reviewed(t: TestContext, replies: Parameters<typeof modelServer>[1]) {
  const s = await closeScan(t)
  const repo = join(
    projectReposDir(s.storage.directory, s.storage.run(s.runId).projectId),
    ...['acme', 'app'],
  )
  writeFileSync(join(repo, PATH), `${LINES.join('\n')}\n`)
  writeFileSync(join(repo, 'POLICY.md'), `${POLICY_TEXT}.\n`)
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['add', '-f', '.'],
    ['commit', '-qm', 'grants'],
  ])
    execFileSync('git', ['-C', repo, ...identity, ...args], { stdio: 'ignore' })
  s.seal(capsuleOf(s.record(ROUND)))
  const { bodies, profile } = await modelServer(t, replies)
  await close(s, liveBinder(profile))
  // `served` also asserts that the run timeline could read back every record this close wrote.
  const { last } = await served(s)
  const detail = s.abstained().at(-1)?.detail
  return {
    bodies,
    recordedChecks: last.leads.map(lead => lead.factCheck),
    requests: bodies.length,
    reason: detail?.['reason'] ?? null,
    isSealed: typeof detail?.['acquittalKey'] === 'string',
    detail: JSON.stringify(detail ?? null),
    judged: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length,
  }
}
const settledAs = (r: Awaited<ReturnType<typeof reviewed>>) => [
  ...[r.reason, r.isSealed, r.judged, r.requests],
]
const UNVERIFIED = 'acquittal_privilege_ceiling_unverified'
const OPEN = 'label_intentionally_open'

describe('1. TP: a line that only admits the caller is no ceiling, whatever the reviewer calls it', () => {
  for (const line of [1, 2])
    test(`line ${line}: the acquittal goes back once, and a second one settles nothing`, async t => {
      const r = await reviewed(t, [
        ...[acquitsOn(line), admitsOnly(line)],
        ...[acquitsOn(line, { violationCase: 'Argued anew.' }), admitsOnly(line)],
      ])
      assert.deepEqual(settledAs(r), [UNVERIFIED, false, 0, 4])
      assert.ok(r.bodies[2]!.includes(`rejected (${UNVERIFIED})`))
      assert.ok(r.bodies[2]!.includes('does not decide how much access'))
    })

  test('the reviewer may convict after the finding, and the finding is kept', async t => {
    const r = await reviewed(t, [...[acquitsOn(1), admitsOnly(1)], submits(CONVICTS)])
    assert.deepEqual(settledAs(r), [null, false, 1, 3])
  })

  test('the same call again is not checked twice', async t => {
    const r = await reviewed(t, [acquitsOn(1), admitsOnly(1), acquitsOn(1), quotes(LINES[0])])
    assert.deepEqual(settledAs(r), [UNVERIFIED, false, 0, 3])
  })

  test('a report that quotes no cited line is asked again, and never acquits', async t => {
    for (const report of [CONSISTENT, quotes(LINES[2]), quotes('can')]) {
      const r = await reviewed(t, [acquitsOn(1), ...Array<typeof report>(9).fill(report)])
      assert.deepEqual([r.reason, r.isSealed, r.judged], [UNVERIFIED, false, 0])
      assert.ok(r.requests > 2 && r.requests < 10)
    }
  })
})

describe('2. CLEAN: a real ceiling lets the acquittal stand', () => {
  for (const line of [3, 4])
    test(`line ${line}: one check, then the acquittal settles`, async t => {
      const r = await reviewed(t, [acquitsOn(line), quotes(LINES[line - 1]!)])
      assert.deepEqual(settledAs(r), [OPEN, true, 0, 2])
      assert.deepEqual(r.recordedChecks, [{ kind: 'consistent', ceilingQuote: LINES[line - 1] }])
      const asked = r.bodies[1]!
      assert.ok(asked.includes('CEILING: how much access') && asked.includes(`${PATH}:${line}`))
      // Nothing but the cited line: no argument, no recorded exchange, no read.
      for (const unseen of ['Any signed-in member is served', READ, VALUE, 'read_pinned_lines'])
        assert.ok(!asked.includes(unseen), unseen)
    })

  test('a corrected citation is checked anew and stands', async t => {
    const r = await reviewed(t, [acquitsOn(1), admitsOnly(1), acquitsOn(3), quotes(LINES[2])])
    assert.deepEqual(settledAs(r), [OPEN, true, 0, 4])
  })
})

test('the run timeline reads back every quote a check can report', () => {
  type Consistent = Extract<SpanClaimFinding, { kind: 'consistent' }>
  // `Required`: a quote field added to the finding fails to compile here until it is listed, and then must parse.
  // `verifiedCeiling` is minted after the check is recorded, so no record carries it.
  const finding: Required<Omit<Consistent, 'verifiedCeiling'>> = {
    ...{ kind: 'consistent', disclaimedBoundaryQuote: 'b', ceilingQuote: 'c' },
  }
  assert.deepEqual(factCheckSchema.parse(finding), finding)
  // The quotes of runs recorded while a conviction was checked too: none is written any more, and each still reads.
  const older = {
    ...{ kind: 'consistent', sensitiveQuote: 's', citedDefectQuote: 'd' },
    disclosedDataQuote: 'r',
  }
  assert.deepEqual(factCheckSchema.parse(older), older)
})

describe('3. policy text and a ceiling are both owed', () => {
  const policy = { policyDisclaimerCitations: [{ path: 'POLICY.md', startLine: 1, endLine: 1 }] }
  const text = call(SPAN_CLAIM_TOOL_NAME, {
    ...{ verdict: 'consistent', disclaimedBoundaryQuote: POLICY_TEXT },
  })
  test('CLEAN: both hold', async t => {
    const r = await reviewed(t, [acquitsOn(3, policy), text, quotes(LINES[2])])
    assert.deepEqual(settledAs(r), [OPEN, true, 0, 3])
    assert.ok(r.detail.includes(POLICY_TEXT))
  })
  test('TP: verified text is no ceiling', async t => {
    const again = acquitsOn(1, { ...policy, violationCase: 'Argued anew.' })
    const r = await reviewed(t, [
      ...[acquitsOn(1, policy), text, admitsOnly(1)],
      ...[again, text, admitsOnly(1)],
    ])
    assert.deepEqual(settledAs(r), [UNVERIFIED, false, 0, 6])
  })
})

describe('4. the gate takes no self-attested ceiling', () => {
  const COMMIT = 'a'.repeat(40)
  const reply: DefenseAttorneyReply = {
    ...{ violationCase: 'v', steelmanDefense: 's', platformGlobalAuthority: 'none' },
    ...{ executedBranchData: 'tenant_private_or_state_change', restrictionBasis: 'none' },
    ...{ executedBranchPolicy: 'authorized_by_role_or_scope', requirementBasis: 'none_found' },
    ...{ effectDataClass: 'metadata', missingFact: null, addressedDenials: [] },
    acquittalGrant: { kind: 'stated', claim: 'privilege_ceiling', decides: 'privilege_ceiling' },
    ...{ primaryEntity: { kind: 'unstated' }, label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED' },
    citations: [{ path: PATH, startLine: 1, endLine: 1, role: 'restriction' }],
    policyDisclaimerCitations: [],
  }
  const checks: readonly SpanVerification[] = [
    {
      kind: 'verified',
      span: {
        ...{ spanId: 's', path: repoPath(PATH), startLine: 1, endLine: 1, commitSha: COMMIT },
        ...{ fileSha256: 'f'.repeat(64), spanSha256: 'e'.repeat(64), text: LINES[0] },
      },
      executableText: LINES[0],
    },
  ]
  const reasonOf = (
    spanClaim: SpanClaimFinding,
    acquittalObligation: AcquittalObligation = 'privilege_ceiling',
  ) => {
    const premise = { ...WRITE_PREMISE, acquittalObligation }
    const input = { reply, checks, premise, intakeCommitSha: COMMIT, spanClaim }
    const settled = settleAdjudicatedConviction(input)
    return settled.kind === 'gap' ? settled.reason : settled.kind
  }

  test('no finding without the minted ceiling settles the acquittal', () => {
    const detail = 'd'
    for (const finding of [
      { kind: 'consistent' },
      { kind: 'consistent', ceilingQuote: LINES[0] },
      { kind: 'consistent', disclaimedBoundaryQuote: POLICY_TEXT },
      { kind: 'contradicted', detail },
      { kind: 'not_established', detail },
      { kind: 'decode_failed', detail },
    ] as const)
      assert.equal(reasonOf(finding), UNVERIFIED, JSON.stringify(finding))
    assert.equal(
      reasonOf({ kind: 'decode_failed', detail }, 'operation_grant'),
      OPEN,
      'no increase, no check',
    )
  })

  test('the brand cannot be written by hand', () => {
    // @ts-expect-error only `checkPrivilegeCeilingClaim` mints a `VerifiedCeiling`
    const forged: VerifiedCeiling = { path: PATH, startLine: 1, endLine: 1, quote: LINES[0] }
    assert.equal(forged.quote, LINES[0])
  })

  test('the decoder needs a quote one cited span holds; other reports keep their finding', () => {
    const spans = [
      { path: PATH, startLine: 3, endLine: 3, role: 'restriction', text: LINES[2] },
    ] as const
    const read = (report: object) =>
      decodePrivilegeCeilingReport(JSON.stringify(report), () => spans.map(s => s.text), spans)
    const ceilingQuote = '!outranks(actor, target)'
    assert.deepEqual(read({ verdict: 'consistent', ceilingQuote }), {
      ...{ kind: 'consistent', ceilingQuote },
    })
    for (const quote of [undefined, 7, '', 'outranks', LINES[3]])
      assert.equal(read({ verdict: 'consistent', ceilingQuote: quote }).kind, 'decode_failed')
    const open = { verdict: 'not_established', unestablished: [{ claim: 'c', evidence: 'e' }] }
    assert.equal(read(open).kind, 'not_established')
  })

  test('the prompt tells admission from a ceiling and names no label', () => {
    for (const told of ['ADMISSION', 'CEILING'])
      assert.ok(PRIVILEGE_CEILING_SYSTEM_PROMPT.includes(told))
    for (const label of ['INTENTIONALLY_OPEN', 'EXPLICIT_RESTRICTION', 'acquit'])
      assert.ok(!PRIVILEGE_CEILING_SYSTEM_PROMPT.includes(label), label)
  })
})
