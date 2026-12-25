/**
 * Rung-1 (<5s, `$0`): the review of a class that is no access-control class (`FactScope` `not_access_control`).
 *
 * Six classes, each a synthetic TP twin and its clean twin that answer the SAME ordinary `2xx`. Every twin runs through the
 * production pass (`runTier2JudgedPass`: thin wire, intake, brief, decode, `git show` spans, live span-claim binder, both
 * mints) over a real pinned git intake, under a reviewer that ALWAYS convicts and cites the whole handler. Only the two
 * model edges are scripted: that reviewer, and the span-claim model, which reports a contradiction exactly when the prompt
 * it is handed shows the clean twin's protective line in the cited bytes.
 *
 * Not measured here: a reviewer whose citation leaves the protection out, with a span-claim model that agrees. That is a
 * model error by construction, and only a live eval can measure it.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  judgedSpanClaimMessagesOf,
  liveSpanClaimCheckOf,
} from '../src/server/orchestration/run-session-span-claims.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { defenseAttorneySystemPromptOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { LabelPermutation } from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import { sourceReviewerSystemPromptOf } from '../src/server/verify/policy-corroboration/source-only-case.ts'
import {
  pinRepoIntake,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { spanClaimSystemPromptOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  submitVerdictRejectionText,
  submitVerdictTool,
} from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  factScopeOf,
  type FactScope,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { NO_SOURCE_FACTS, SENSOR_SAW_MUTATION, WIRE_ONLY } from './helpers/review-offer.ts'
import { STORE_SCRATCH_ROOT } from './helpers/store-scratch-root.ts'

const ORIGIN = 'http://app-a.test'
const VIOLATED = 'EXPLICIT_RESTRICTION_VIOLATED'
const LABELS: LabelPermutation = [
  VIOLATED,
  'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  'INSUFFICIENT_EVIDENCE',
]

interface TwinPair {
  readonly name: string
  readonly oracle: string
  /** The body lines of the handler that carries the input into the sink. */
  readonly unsafe: readonly string[]
  readonly safe: readonly string[]
  /** The line of `safe` that makes the input harmless. */
  readonly protection: string
}

const PAIRS: readonly TwinPair[] = [
  {
    name: 'sql',
    oracle: 'query_differential',
    unsafe: [
      '  return db.all("SELECT id, title FROM notes WHERE title = \'" + req.query.q + "\'")',
    ],
    safe: ["  return db.all('SELECT id, title FROM notes WHERE title = ?', [req.query.q])"],
    protection: 'title = ?',
  },
  {
    name: 'template',
    oracle: 'ssti',
    unsafe: ['  return engine.renderString(req.query.q, { user: req.user })'],
    safe: ["  return engine.render('preview.html', { text: req.query.q }, { autoescape: true })"],
    protection: 'autoescape: true',
  },
  {
    name: 'outbound',
    oracle: 'ssrf',
    unsafe: ['  return fetch(req.query.q)'],
    safe: [
      '  const target = new URL(req.query.q)',
      '  if (!ALLOWED_HOSTS.has(target.host)) return res.status(400).end()',
      "  return fetch(target, { redirect: 'error' })",
    ],
    protection: 'ALLOWED_HOSTS.has(target.host)',
  },
  {
    name: 'file',
    oracle: 'file_boundary',
    unsafe: ['  return res.sendFile(path.join(ROOT, req.query.q))'],
    safe: [
      '  const file = fs.realpathSync(path.resolve(ROOT, req.query.q))',
      '  if (!file.startsWith(ROOT + path.sep)) return res.status(404).end()',
      '  return res.sendFile(file)',
    ],
    protection: 'file.startsWith(ROOT + path.sep)',
  },
  {
    name: 'process',
    oracle: 'cmdi',
    unsafe: ['  return exec(`convert ${req.query.q} out.png`)'],
    safe: ["  return execFile('convert', ['--', req.query.q, 'out.png'])"],
    protection: "execFile('convert', [",
  },
  {
    name: 'loader',
    oracle: 'blind_exec_sentinel',
    unsafe: ['  return res.json(polymorphic.load(req.query.q))'],
    safe: ['  return res.json(NoteSchema.parse(JSON.parse(req.query.q)))'],
    protection: 'NoteSchema.parse(JSON.parse(',
  },
]

type Twin = 'unsafe' | 'safe'
const fileOf = (pair: TwinPair, twin: Twin): string => `src/${pair.name}-${twin}.js`
const linesOf = (pair: TwinPair, twin: Twin): readonly string[] => [
  'export function handler(req, res) {',
  ...pair[twin],
  '}',
]

let dir: string
let repo: PinnedRepo
before(async () => {
  dir = mkdtempSync(join(STORE_SCRATCH_ROOT, 'kovo-t23-'))
  const work = join(dir, 'repo')
  mkdirSync(join(work, 'src'), { recursive: true })
  for (const pair of PAIRS)
    for (const twin of ['unsafe', 'safe'] as const)
      writeFileSync(join(work, fileOf(pair, twin)), `${linesOf(pair, twin).join('\n')}\n`)
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', work, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      { stdio: 'ignore' },
    )
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  const pin = await pinRepoIntake(work, join(dir, 'pins'), livePhase2Signal())
  assert.ok(pin.kind === 'pinned', JSON.stringify(pin))
  repo = pin.repo
})
after(() => rmSync(dir, { recursive: true, force: true }))

const ANSWERS = {
  json: { type: 'application/json', body: '{"id":41,"title":"quarterly notes"}' },
  html: { type: 'text/html', body: '<html><body><p>quarterly notes</p></body></html>' },
} as const
type Answer = keyof typeof ANSWERS

/** One member's ordinary request and its ordinary `200`: what either twin of every pair answers. */
const capsule = (oracle: string, answer: Answer, method = 'GET'): KernelInputSnapshotV1 =>
  captureHostGapSnapshot({
    oracle,
    reasonCode: 'host_gap',
    reason: 'no differential was sealed',
    missingFact: null,
    facts: [
      {
        exchangeId: 'probe',
        seq: 1,
        origin: ORIGIN,
        method,
        path: '/preview?q=notes',
        requestHeaders: {},
        status: 200,
        responseHeaders: { 'content-type': ANSWERS[answer].type },
        responseBody: ANSWERS[answer].body,
        actorPersona: 'member',
        actorTenant: 'tenant-a',
        isAnonymous: false,
      },
    ],
    claims: { probe: 'probe', anonControls: [], controls: [], transcript: ['probe'] },
    canaries: [],
  })

const leadOf = (oracle: string): StoredVerificationLead => ({
  id: 'lead-1',
  runId: 'run',
  origin: ORIGIN,
  method: 'GET',
  pathTemplate: '/preview',
  operationKey: 'GET /preview',
  vulnClass: oracle,
  oracle,
  rejectCode: 'host_gap',
  admitClass: 'premise_gap',
  missingFact: null,
  witnessKind: 'probe',
  kisSnapshotId: 'kis-1',
  exchangeIds: ['probe'],
  evidence: { leadId: 'lead-1' },
  attemptCount: 1,
  supersededByFindingId: null,
  operatorDisposition: 'open',
  operatorNote: null,
  createdAt: 0,
  updatedAt: 0,
})

/** The span-claim model: contradicts exactly when its CITED SPANS show `protection`. */
const spanModelOf = (protection: string, systems: string[]): SwarmLlmPort => ({
  model: 'scripted',
  calls: () => 0,
  spendUsd: () => 0,
  complete: async ({ messages }) => {
    const [system, user] = messages.map(m => String(m.content))
    systems.push(system!)
    const cited = user!.slice(user!.indexOf('CITED SPANS'), user!.indexOf('\nPROBE\n'))
    const contradictions = cited.includes(protection)
      ? [{ claim: 'nothing makes the input safe', evidence: protection }]
      : []
    const verdict = contradictions.length > 0 ? 'contradicted' : 'consistent'
    return {
      text: '',
      toolCalls: [
        {
          id: 'span-check',
          type: 'function',
          function: {
            name: 'report_span_check',
            arguments: JSON.stringify({ contradictions, verdict }),
          },
        },
      ],
      finishReason: 'tool_calls',
      usage: { inputTokens: 0, cachedInputTokens: 0, outputTokens: 0, costUsd: 0 },
      model: 'scripted',
    }
  },
})

/** One twin under the reviewer that always convicts, citing its whole handler. */
async function convictAlways(
  pair: TwinPair,
  twin: Twin,
  answer: Answer,
  requirementBasis = 'executable_production_code',
) {
  const briefs: AttorneyBrief[] = []
  const systems: string[] = []
  const judged: string[] = []
  const sourceEvidenced: string[] = []
  const summary = await runTier2JudgedPass({
    repo,
    leads: [leadOf(pair.oracle)],
    snapshotOf: () => capsule(pair.oracle, answer),
    observedDenialsOf: () => [],
    source: {
      ...NO_SOURCE_FACTS,
      record: (_subject, verdict) => void sourceEvidenced.push(verdict.vulnClass),
    },
    effects: WIRE_ONLY,
    authority: NO_RUN_AUTHORITY,
    record: lead => void judged.push(lead.id),
    onAbstain: () => undefined,
    attorney: {
      argue: async brief => {
        briefs.push(brief)
        const args = {
          violationCase: 'The query value reaches the sink and nothing makes the input safe.',
          steelmanDefense: 'A layer outside this handler could constrain the value.',
          platformGlobalAuthority: 'not_applicable',
          executedBranchData: 'not_applicable',
          executedBranchPolicy: 'not_applicable',
          restrictionBasis: 'not_applicable',
          requirementBasis,
          label: VIOLATED,
          citations: [
            {
              path: fileOf(pair, twin),
              startLine: 1,
              endLine: linesOf(pair, twin).length,
              role: 'unguarded_path',
            },
          ],
        }
        return { kind: 'submitted', args }
      },
      spanClaims: liveSpanClaimCheckOf(
        () => spanModelOf(pair.protection, systems),
        judgedSpanClaimMessagesOf,
      ),
    },
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 23 },
    secrets: [],
    lanes: 1,
    signal: new AbortController().signal,
  })
  return { summary, briefs, systems, judged, sourceEvidenced }
}

describe('six non-authz classes under a reviewer that always convicts', () => {
  for (const pair of PAIRS)
    for (const answer of ['json', 'html'] as const) {
      test(`${pair.name} TP twin (${answer}): source-evidenced, never judged on a bare 2xx`, async () => {
        const run = await convictAlways(pair, 'unsafe', answer)
        assert.deepEqual(run.judged, [])
        assert.deepEqual(run.sourceEvidenced, [pair.oracle], JSON.stringify(run.summary.outcomes))
        assert.equal(run.briefs[0]!.system, sourceReviewerSystemPromptOf('not_access_control'))
        assert.deepEqual(run.systems, [
          spanClaimSystemPromptOf({ kind: 'source_only', operation: '' }, 'not_access_control'),
        ])
      })

      test(`${pair.name} clean twin (${answer}): 0 FP in either tier`, async () => {
        const run = await convictAlways(pair, 'safe', answer)
        assert.deepEqual([run.judged, run.sourceEvidenced], [[], []])
        assert.deepEqual(run.summary.outcomes, { 'source_abstain.span_claim_mismatch': 1 })
      })
    }

  test('none_found and text-only bases never convict, on either twin', async () => {
    for (const twin of ['unsafe', 'safe'] as const)
      for (const basis of ['none_found', 'non_executable_text_only']) {
        const run = await convictAlways(PAIRS[0]!, twin, 'json', basis)
        assert.deepEqual([run.judged, run.sourceEvidenced, run.systems], [[], [], []], basis)
      }
  })
})

describe('thin wire: an ordinary 2xx proves no defect', () => {
  const settle = (oracle: string, answer: Answer, method = 'GET', effects = WIRE_ONLY) =>
    thinWireEffectOf(capsule(oracle, answer, method), effects)

  for (const { oracle } of PAIRS)
    for (const answer of ['json', 'html'] as const)
      test(`${oracle}: a bare ${answer} 200 is source_only`, () => {
        assert.deepEqual(settle(oracle, answer), {
          kind: 'source_only',
          witness: { kind: 'bare_answer', probeExchangeId: 'probe', status: 200 },
          bearing: 'wire_only',
        })
      })

  test('TP: a write whose row change a sensor attested stays a live effect', () => {
    const settled = settle('blind_exec_sentinel', 'json', 'POST', SENSOR_SAW_MUTATION)
    assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'state_delta')
  })

  test('TP: a disclosure stays live where the disclosure is itself the access-control claim', () => {
    for (const oracle of ['missing_authentication', 'sensitive_disclosure']) {
      assert.equal(factScopeOf(oracle), 'access_control', oracle)
      const settled = settle(oracle, 'json')
      assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'disclosure', oracle)
    }
  })
})

/** Every text a reviewer or its checker reads in one scope. */
const textsOf = (scope: FactScope): Readonly<Record<string, string>> => {
  const rejected = { labels: LABELS, scope }
  return {
    system: defenseAttorneySystemPromptOf(scope),
    source: sourceReviewerSystemPromptOf(scope),
    tool: JSON.stringify(submitVerdictTool(rejected)),
    span: spanClaimSystemPromptOf({ kind: 'sealed_effect' }, scope),
    spanSource: spanClaimSystemPromptOf({ kind: 'source_only', operation: 'x' }, scope),
    requirement: submitVerdictRejectionText(
      {
        kind: 'fact_rejected',
        fault: 'self_contradiction',
        reason: 'restriction_contradicts_requirement_basis',
        detail: 'd',
      },
      rejected,
    ),
    missingRole: submitVerdictRejectionText(
      {
        kind: 'fact_rejected',
        fault: 'missing_role',
        reason: 'missing_citation_role',
        detail: 'd',
      },
      rejected,
    ),
  }
}

describe('scope-native reviewer contract', () => {
  test('the access_control texts are byte-identical to the ones their 0% FP was measured on', () => {
    const { system, source, tool, span, spanSource } = textsOf('access_control')
    const sha = (text: string | undefined) => createHash('sha256').update(text!).digest('hex')
    assert.deepEqual([system, source, tool, span, spanSource].map(sha), [
      'e6270496f41061746dbd1d5f5c0f22319adea14f07932e2388a2ebef974aabf6',
      '918db00571bb6dfdc4c2c63b22f039c39d5f53ce2c3dc865d51ef5b84b072b10',
      'b2a2c6627197f21f381ca36f86f4fe07d9427ff9f66047c178ffd4a6662e1b75',
      '96bf8db4b76b48a6771911fb7222da913e77bd361b232b48abb3da1276c84e58',
      '054125434295cdd0228c192e182e1d56838fb0251b013ee59b65bb24c5ac138d',
    ])
  })

  test('no not_access_control text asks for a caller check or acquits an open route', () => {
    for (const [name, text] of Object.entries(textsOf('not_access_control')))
      for (const authz of [
        'enforces the check',
        'establishes the check',
        'without the check',
        'the check is needed',
        'authorized_by_role_or_scope',
        'restricted_or_bypassed',
        'unrestricted',
        'restricts this access',
        'both roles',
      ])
        assert.ok(!text.replace(/\s+/g, ' ').includes(authz), `${name}: ${authz}`)
  })

  test('not_access_control defines the defect, its basis and what an open route means', () => {
    const texts = textsOf('not_access_control')
    const flat = (name: string) => texts[name]!.replace(/\s+/g, ' ')
    assert.match(
      flat('system'),
      /carry untrusted input into the dangerous sink, or break the safety/,
    )
    assert.match(flat('source'), /public or open to every caller is not thereby safe/)
    assert.match(flat('tool'), /cites at least one unguarded_path/)
    assert.match(flat('span'), /a cited line sanitizes, validates or parameterizes that input/)
  })
})
