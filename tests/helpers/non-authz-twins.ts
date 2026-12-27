/**
 * One reviewer that ALWAYS convicts over TP / clean twin pairs of classes that are no access-control class: the production
 * pass (`runTier2JudgedPass`) over a real pinned git intake. Only the two model edges are scripted: that reviewer, and the
 * span-claim model, which contradicts exactly when the cited bytes show the clean twin's protective line.
 */
import { UNRECORDED_REVIEW } from '../../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { after, before } from 'node:test'
import type { SwarmLlmPort } from '../../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  judgedSpanClaimMessagesOf,
  liveSpanClaimCheckOf,
} from '../../src/server/orchestration/run-session-span-claims.ts'
import type { StoredVerificationLead } from '../../src/server/storage/repos/verification-leads.ts'
import {
  runTier2JudgedPass,
  type AttorneyBrief,
} from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { LabelPermutation } from '../../src/server/verify/policy-corroboration/reviewer-reply.ts'
import {
  pinRepoIntake,
  type PinnedRepo,
} from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import { NO_RUN_AUTHORITY } from '../../src/server/verify/policy-corroboration/state-pollution.ts'
import type { KernelInputSnapshotV1 } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../../src/server/verify/replay/kis-host-gap-capsule.ts'
import { livePhase2Signal } from './branded-seams.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './review-offer.ts'
import { STORE_SCRATCH_ROOT } from './store-scratch-root.ts'

const ORIGIN = 'http://app-a.test'
const VIOLATED = 'EXPLICIT_RESTRICTION_VIOLATED'
export const NON_AUTHZ_LABELS: LabelPermutation = [
  VIOLATED,
  'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  'INSUFFICIENT_EVIDENCE',
]

export interface TwinPair {
  /** The verb of the recorded request. */
  readonly method: string
  readonly name: string
  readonly oracle: string
  /** The body lines of the handler that carries the input into the sink. */
  readonly unsafe: readonly string[]
  readonly safe: readonly string[]
  /** The line of `safe` that makes the input harmless. */
  readonly protection: string
}

type Twin = 'unsafe' | 'safe'
const fileOf = (pair: TwinPair, twin: Twin): string => `src/${pair.name}-${twin}.js`
const linesOf = (pair: TwinPair, twin: Twin): readonly string[] => [
  'export function handler(req, res) {',
  ...pair[twin],
  '}',
]

const ANSWERS = {
  json: { type: 'application/json', body: '{"id":41,"title":"quarterly notes"}' },
  html: { type: 'text/html', body: '<html><body><p>quarterly notes</p></body></html>' },
} as const
export type Answer = keyof typeof ANSWERS

/** One member's ordinary request and its ordinary `200`: what either twin of every pair answers. */
export const capsule = (oracle: string, answer: Answer, method: string): KernelInputSnapshotV1 =>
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

const leadOf = ({ oracle, method }: TwinPair): StoredVerificationLead => ({
  id: 'lead-1',
  runId: 'run',
  origin: ORIGIN,
  method,
  pathTemplate: '/preview',
  operationKey: `${method} /preview`,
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

/** Pins one repo holding both twins of every pair for the test file, and reviews any of them. */
export function nonAuthzTwinHarness(pairs: readonly TwinPair[]) {
  let dir: string
  let repo: PinnedRepo
  before(async () => {
    dir = mkdtempSync(join(STORE_SCRATCH_ROOT, 'kovo-t23-'))
    const work = join(dir, 'repo')
    mkdirSync(join(work, 'src'), { recursive: true })
    for (const pair of pairs)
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
      timeline: UNRECORDED_REVIEW,
      repo,
      leads: [leadOf(pair)],
      snapshotOf: () => capsule(pair.oracle, answer, pair.method),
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
      onProviderStrain: () => () => undefined,
      signal: new AbortController().signal,
    })
    return { summary, briefs, systems, judged, sourceEvidenced }
  }

  return { convictAlways }
}
