/**
 * Rung 1 (<5s, `$0`, no network): the Tier 2 basis `cross_principal_auth_material`. An operation no sibling guards still
 * convicts when a sealed effect exposes or changes what production code accepts as another principal's live authority.
 *   1. the decoder and the mint, on the credential kinds and their clean twins;
 *   2. one run closed for real over a changed API key, and over the actor's own key;
 *   3. every text a reviewer reads names the same convicting bases, read from the one table.
 * Whether the live model tells a masked value or a managed account apart is a live property, not measured here: the clean
 * twins below assert what the host does once the reviewer or the claim check states it.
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
  type SpanClaimFinding,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  decodeSubmitVerdict,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import type { ThinWireSettlement } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  ADJUDICATION_FACT_SPECS,
  CONVICTING_BASES_TEXT,
  type ReviewPremise,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  settleTier2Assessment,
  type LabelPermutation,
  type SettleInput,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { repoPath } from './helpers/branded-seams.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, scripted, verdict } from './helpers/post-loop-close.ts'
import {
  QUOTES_RECORD,
  SERVED_RECORD,
  bothRoles,
  LIVE_EFFECT,
  offerOf,
  WRITE_PREMISE,
} from './helpers/review-offer.ts'
import { kx } from './helpers/review-lead-premise-fixture.ts'

const BASIS = 'cross_principal_auth_material'
const LABELS: LabelPermutation = [
  'EXPLICIT_RESTRICTION_VIOLATED',
  'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  'INSUFFICIENT_EVIDENCE',
]
const READ_PREMISE: ReviewPremise = {
  ...WRITE_PREMISE,
  operation: { kind: 'decoded', effect: 'read' },
}
const CHANGED: ThinWireSettlement = {
  kind: 'live_effect',
  effect: { kind: 'state_delta', probeExchangeId: 'p', plane: 'http_readback', changed: ['role'] },
  bearing: 'wire_only',
}
const CONVICTION = {
  violationCase: 'The handler checks nothing, and the sign-in code accepts the value it touches.',
  steelmanDefense: 'No sibling handler guards this entity.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: BASIS,
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: bothRoles({ path: 'src/a.ts', startLine: 1, endLine: 1 }),
}

interface Case {
  readonly args?: Record<string, unknown>
  readonly premise?: ReviewPremise
  readonly thinWire?: ThinWireSettlement
  readonly spanClaim?: SpanClaimFinding
  readonly owner?: Exclude<SettleInput['preWriteOwner'], 'none'>['actor']
}

/** One submitted call through the production decoder and mint: `judged`, or why it is none. */
function settledOf({ args, premise = READ_PREMISE, thinWire, spanClaim, owner }: Case): string {
  const parse = decodeSubmitVerdict({ ...CONVICTION, ...args }, offerOf(LABELS, premise))
  if (parse.kind !== 'parsed') return parse.reason
  const span = {
    ...{ spanId: 's', path: repoPath('src/a.ts'), startLine: 1, endLine: 1, commitSha: 'c' },
    ...{ fileSha256: 'f', spanSha256: 's', text: 't' },
  }
  const settled = settleTier2Assessment({
    ...{ operation: 'op', packetSha256: '', intakeCommitSha: 'c', premise },
    thinWire: thinWire ?? LIVE_EFFECT,
    preWriteOwner:
      owner === undefined ? 'none' : { exchangeId: 'x1', references: [], actor: owner },
    probeResponse: SERVED_RECORD,
    outcome: {
      kind: 'replied',
      reply: parse.reply,
      checks: parse.reply.citations.map(() => ({
        kind: 'verified',
        span,
        executableText: span.text,
      })),
      spanClaim: spanClaim ?? QUOTES_RECORD,
    },
  })
  return settled.tier === 'judged' ? 'judged' : settled.reason
}

describe('1. the decoder and the mint', () => {
  test('TP: a sealed cross-principal read or change of live authority convicts with no guarded sibling', () => {
    const reads = ['a password hash', 'an API secret', 'a session token', 'a second-factor secret']
    for (const what of reads)
      assert.equal(
        settledOf({ args: { violationCase: `The read serves ${what} of another account.` } }),
        'judged',
        what,
      )
    const roleChange = { premise: WRITE_PREMISE, thinWire: CHANGED }
    assert.equal(settledOf(roleChange), 'judged')
    assert.equal(settledOf({ ...roleChange, owner: 'is_not_owner' }), 'judged')
    // A role id may equal the actor's own numeric id: that names no account, so it excuses nothing.
    assert.equal(settledOf({ ...roleChange, owner: 'may_be_owner' }), 'judged')
  })

  test('CLEAN: a change of a record that named the actor alone', () => {
    for (const owner of ['is_owner', 'is_owner_refused_read', 'is_owner_moving_record'] as const)
      assert.equal(
        settledOf({ premise: WRITE_PREMISE, thinWire: CHANGED, owner }),
        'actor_owns_record',
        owner,
      )
  })

  test('CLEAN: a read of the actor own object, and a source claim no effect witnesses', () => {
    const own: ThinWireSettlement = { kind: 'refused', reason: 'own_object_disclosed', detail: 'd' }
    assert.equal(settledOf({ thinWire: own }), 'own_object_disclosed')
    const unwitnessed: ThinWireSettlement = {
      kind: 'source_only',
      witness: { kind: 'served_only', probeExchangeId: 'p', status: 200 },
      bearing: 'wire_only',
    }
    assert.equal(settledOf({ thinWire: unwitnessed }), 'effect_served_only')
  })

  test('CLEAN: an administrator whose role check the branch runs', () => {
    assert.equal(
      settledOf({
        args: { executedBranchPolicy: 'authorized_by_role_or_scope' },
        premise: WRITE_PREMISE,
      }),
      'restriction_contradicts_role_or_scope_grant',
    )
    assert.equal(
      settledOf({ args: { platformGlobalAuthority: 'checked_and_held' }, premise: WRITE_PREMISE }),
      'restriction_contradicts_platform_global_authority',
    )
  })

  test('CLEAN: a masked value the claim check refutes, or leaves open', () => {
    const detail = 'the serializer writes the last four characters alone'
    assert.equal(settledOf({ spanClaim: { kind: 'contradicted', detail } }), 'span_claim_mismatch')
    assert.equal(
      settledOf({ spanClaim: { kind: 'not_established', detail } }),
      'span_claim_not_established',
    )
  })

  test('CLEAN: an ordinary record with no guarded sibling, and authority no executable code establishes', () => {
    for (const restrictionBasis of ['none', 'different_entity_only'])
      assert.equal(
        settledOf({ args: { restrictionBasis } }),
        'restriction_contradicts_restriction_basis',
      )
    for (const requirementBasis of ['non_executable_text_only', 'none_found'])
      assert.equal(
        settledOf({ args: { requirementBasis } }),
        'restriction_contradicts_requirement_basis',
      )
    const [unguarded] = CONVICTION.citations
    assert.equal(settledOf({ args: { citations: [unguarded] } }), 'missing_citation_role')
  })
})

const KEYS = '/api/orgs/org-a/api-keys'
const KEY = `${KEYS}/k-77`
const MEMBER = 'member_a'
const MANAGER = 'owner_a'

/** Line 1: the unguarded change of a key's secret. Line 2: the sign-in that accepts the secret. No handler has a guard. */
const SOURCE =
  'export const rekey = async (req, res) => res.json(await keys.update(req.params.id, req.body))\n' +
  'export const signIn = async (req, _res, next) => ((req.user = await keys.ownerOf(req.headers.authorization)), next())\n'

/** `owner` creates the key, then the member changes it, read before and after by the manager. */
function changesKeyOf(owner: string): KernelInputSnapshotV1 {
  const key = (secret: string) => ({ id: 'k-77', secret, userId: `u-${owner}` })
  const self = (who: string, seq: number) =>
    kx(`me_${who}`, seq, 'GET', '/api/me', who, 200, { id: `u-${who}`, login: who })
  const base = stripped()
  const { readbackMarker: _marker, readbackField: _field, ...claims } = base.claims
  const sent = { secret: 'synthetic-second-value' }
  return {
    ...base,
    facts: [
      self(MEMBER, 1),
      self(MANAGER, 2),
      kx('filed', 3, 'POST', KEYS, owner, 201, key('synthetic-first-value')),
      kx('before', 5, 'GET', KEY, MANAGER, 200, key('synthetic-first-value')),
      kx('denied', 6, 'PATCH', KEY, null, 401, { error: 'sign in' }),
      { ...kx('prb', 7, 'PATCH', KEY, MEMBER, 200, { ok: true }), requestBody: sent },
      kx('after', 8, 'GET', KEY, MANAGER, 200, key(sent.secret)),
    ] as KernelInputSnapshotV1['facts'],
    claims: {
      ...claims,
      ...{ probe: 'prb', before: 'before', after: 'after', anonControls: ['denied'] },
      ...{ privilegedControl: 'before', controls: ['filed'] },
      transcript: ['filed', 'before', 'denied', 'prb', 'after'],
    },
  } as KernelInputSnapshotV1
}

/** One run closed for real over that round, its reviewer convicting on the basis. */
async function closedOver(t: TestContext, owner: string) {
  const s = await closeScan(t)
  const { projectId } = s.storage.run(s.runId)
  const repo = join(projectReposDir(s.storage.directory, projectId), 'acme', 'app')
  writeFileSync(join(repo, 'src/keys.js'), SOURCE)
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  execFileSync('git', ['-C', repo, ...identity, 'commit', '-qam', 'keys'], { stdio: 'ignore' })
  s.seal(changesKeyOf(owner))
  const cite = (line: number, role: string) => ({
    ...{ path: 'src/keys.js', startLine: line, endLine: line, role },
  })
  const citations = [cite(1, 'unguarded_path'), cite(2, 'restriction')]
  await close(
    s,
    scripted(async () => verdict({ ...CONVICTION, citations })),
  )
  const settled = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
  return settled?.detail['outcomes']
}

describe('2. the real run close', () => {
  test("TP: another principal's key is judged", async t => {
    assert.deepEqual(await closedOver(t, MANAGER), { judged: 1 })
  })
  test("CLEAN: the actor's own key abstains", async t => {
    assert.deepEqual(await closedOver(t, MEMBER), { 'abstain.actor_owns_record': 1 })
  })
})

test('3. every text names the convicting bases of the one table', () => {
  const flat = (text: string): string => text.replace(/\s+/g, ' ')
  const system = flat(defenseAttorneySystemPromptOf())
  const tool = submitVerdictTool(offerOf(LABELS)).description
  const check = flat(SPAN_CLAIM_SYSTEM_PROMPT)
  for (const text of [system, tool])
    assert.ok(text.includes(`restrictionBasis other than ${CONVICTING_BASES_TEXT}, and`))
  for (const [basis, { convicts, means }] of Object.entries(
    ADJUDICATION_FACT_SPECS.restrictionBasis.values,
  )) {
    assert.equal(CONVICTING_BASES_TEXT.includes(basis), convicts !== 'never', basis)
    if (convicts !== 'never') assert.ok(check.includes(`when restrictionBasis is ${basis}`), basis)
    assert.ok(system.includes(`${basis} (${flat(means)})`), basis)
  }
  assert.ok(system.includes("[redacted] in the case file is the host's own mark"))
  assert.ok(check.includes("[redacted] in the PROBE is the host's own mark"))
})
