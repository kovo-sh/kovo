/**
 * OPUS56 PR D (`flash-trace-dx-and-prompt-deletions`): the facts a rejected `--prove` already computes reach the worker,
 * and the deleted prompt boilerplate stays deleted.
 *   - the rejecting round's computed wire `trace`, the kernel obligation's cause operands and every NON-first universal
 *     candidate's own reject facts survive into the plain-text verdict and the staged `p<N>.json`;
 *   - an actor-scoped `[not_applicable]` renders `scope=actor persona=<p>`;
 *   - a flagless `kovo.prove(...)` script takes `--op` / `--parent-receipt` (an explore script still refuses them, exit 2)
 *     and a confirmation without `--op` keys coverage on its attested probe under the settled oracle;
 *   - no repeated spawn order, unscoped-twin coaching, empty verdict-channel section, stale `--prove <oracle>` grammar or
 *     dead `errors/index.md` reference rides any prompt.
 * Real producers end to end (settlement dispatch -> rejection diagnostics -> verdict renderer -> scratch staging); the
 * only inputs are host-recorded exchange records and candidate settle results. Hermetic, `$0`, well under 2s.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import {
  kovoRunRouteUsageError,
  parseKovoRunArgv,
  renderProveRun,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  proveDispositionOf,
  settledOracleOf,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { renderSharedPlaneReadme } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import * as swarmFloor from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
  type SwarmSessionKind,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  rejectedProofOutcome,
  type RecordedProveExchange,
  type RejectedRoundRecord,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settleUniversalSet } from '../src/server/verify/coding-prove/route-settlement-dispatch.ts'
import type { SealedRoundFacts } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'

const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})

const exchange = (seq: number, persona: string, status: number): RecordedProveExchange => ({
  exchangeId: `ex-${seq}`,
  seq,
  origin: 'http://127.0.0.1:9',
  method: 'GET',
  path: `/api/orders/${seq}`,
  pathAndQuery: `/api/orders/${seq}`,
  query: {},
  rawRequestUrl: `http://127.0.0.1:9/api/orders/${seq}`,
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"id":1,"owner":"a"}',
  responseJson: { id: 1, owner: 'a' },
  actorPersona: persona,
  actorTenant: null,
  actorRole: null,
  credentialFingerprint: `fp-${persona}`,
  roleTag: seq === 1 ? 'victimSetup' : 'probe',
  usedHandles: [],
})

const ROUND: RejectedRoundRecord = {
  exchanges: [exchange(1, 'alice', 200), exchange(2, 'bob', 200)],
  mintKinds: [],
  browserRoleTags: [],
  boundParams: [],
  console: [],
  scrub: text => text,
}

/** Candidate 1: the kernel's obligation UNSAT (cause operands); candidate 2: a settlement's typed grant-veto fact. */
const FIRST: RoundExecutionResult = {
  confirmed: false,
  reasonCode: 'obligation_unsat',
  failedStage: 'kernel',
  obligationUnsat: {
    ok: false,
    code: 'probe_after_grant',
    cause: { kind: 'not_before', relation: 'after' },
    citations: { exchangeIds: ['ex-1#1'], role: 'obligation_arm' },
    nextMove: 'sequence_arms',
    edit: { path: [0], rewitness: ['grant'] },
    core: ['probe_after_grant'],
  },
}
const SECOND: RoundExecutionResult = {
  confirmed: false,
  reasonCode: 'prior_grant_veto',
  failedStage: 'kernel',
  facts: {
    kind: 'grant_veto',
    citationScope: 'in_window',
    citedExchangeId: 'ex-1',
    grantActorIsProbePersona: true,
    sameCredentialFingerprint: true,
    grantTenantIsOwner: false,
    reanchor: { kind: 'none' },
  },
}

/** A universal set whose two candidates both reject, through the real dispatch, diagnostics and verdict renderer. */
async function rejectedUniversalVerdict(): Promise<{ text: string; saved: Record<string, any> }> {
  const facts = { proveCalls: 1 } as unknown as SealedRoundFacts
  const result = await settleUniversalSet(
    facts,
    [
      { oracle: 'bola', settle: async () => FIRST },
      { oracle: 'bfla', settle: async () => SECOND },
    ],
    () => {},
  )
  const outcome = rejectedProofOutcome({
    round: 1,
    round1: ROUND,
    input: { oracle: 'universal', script: 'await kovo.prove({ probe })' },
    result,
    evidence: { kind: 'unbound', reason: 'test_no_fact_log' },
    notes: new Map(),
    onCounter: undefined,
    detail: [],
  })
  const req = {
    oracle: 'universal',
    dryRun: false,
    script: 'await kovo.prove({ probe })',
    output: 'text' as const,
    savedSeq: 1,
  }
  const r = renderProveRun(req, outcome, new KovoRunRecipeCards())
  const dir = mkdtempSync(join(tmpdir(), 'flash-trace-dx-'))
  dirs.push(dir)
  const scratch = new WorkerScratch(dir, undefined)
  const run = { script: req.script, output: r.text, exitCode: r.exitCode, outcome }
  const at = { confirmed: r.confirmed, mode: null, opKey: null, dryRun: false }
  scratch.stageProveRun(1, { ...run, ...at }, () => {})
  const saved = JSON.parse(readFileSync(join(scratch.exploreDir, 'p1.json'), 'utf8'))
  return { text: r.text, saved }
}

describe('rejected --prove: computed facts reach text and p<N>.json', () => {
  it('renders the wire trace, obligation operands and the non-first candidate facts', async () => {
    const { text, saved } = await rejectedUniversalVerdict()
    const lines = text.split('\n')
    // The reject rests on the first candidate, so the header names it.
    assert.match(lines[0] ?? '', / obligation_unsat bola r1$/)
    // Wire trace: each timeline row carries its computed wire facts (role tag, sent keys, seen response shape).
    const at = lines.indexOf('timeline:')
    assert.ok(at > 0, text)
    assert.match(
      lines[at + 1] ?? '',
      /^ {2}#1 \S+ 200 GET \/api\/orders\/1 \| alice \[victimSetup\] /,
    )
    assert.match(
      lines[at + 2] ?? '',
      /^ {2}#2 \S+ 200 GET \/api\/orders\/2 \| bob \[probe\] .*seen:/,
    )
    // Obligation operands: the cause's own fields beside its kind.
    const kernel = lines.find(l => l.startsWith('kernel: ')) ?? ''
    assert.match(
      kernel,
      /witness=obligation code=probe_after_grant cause=not_before cause\.relation=after/,
    )
    // The 2nd candidate's own typed facts (the 1st one's are the verdict's `kernel:` line).
    const candidates = lines.filter(l => l.startsWith('candidate: '))
    assert.equal(candidates.length, 1, text)
    assert.match(candidates[0]!, /^candidate: bfla reason=prior_grant_veto stage=kernel /)
    assert.match(candidates[0]!, /fact grant_veto citationScope=in_window citedExchangeId=ex-1 /)
    // p<N>.json carries the same projection (trace + candidate facts) beside the obligation witness operands.
    assert.equal(saved['diagnostics'].trace.length, 2)
    assert.match(saved['diagnostics'].trace[1], /#2 bob \[probe\]/)
    const [c] = saved['diagnostics'].candidateRejects
    assert.equal(c.oracle, 'bfla')
    assert.equal(c.reasonCode, 'prior_grant_veto')
    assert.equal(c.facts.witness.kind, 'typed_fact')
    assert.equal(c.facts.witness.fact.kind, 'grant_veto')
    assert.deepEqual(saved['facts'].witness.cause, { kind: 'not_before', relation: 'after' })
  })

  it('renders scope=actor on an actor-scoped [not_applicable]', () => {
    const outcome: ProofScriptOutcome = {
      confirmed: false,
      oracle: 'bola',
      round: 1,
      reasonCode: 'probe_not_2xx',
      timeline: [
        {
          exchangeId: 'ex-1',
          persona: 'bob',
          method: 'GET',
          path: '/api/orders/1',
          wireRoute: '/api/orders/:id',
          status: 403,
        },
      ],
    }
    const req = {
      oracle: 'bola',
      dryRun: false,
      script: 'x',
      output: 'text' as const,
      savedSeq: 1,
      op: 'GET /api/orders/:id',
    }
    const text = renderProveRun(req, outcome, new KovoRunRecipeCards()).text
    const [header, why] = text.split('\n')
    assert.equal(header, 'REJECTED [not_applicable] probe_not_2xx bola r1')
    assert.match(why ?? '', /^why: stage settlement reason probe_not_2xx scope=actor persona=bob$/)
    const json = renderProveRun({ ...req, output: 'json' }, outcome, new KovoRunRecipeCards())
    assert.deepEqual(JSON.parse(json.text).scope, { kind: 'actor', persona: 'bob' })
  })
})

describe('flagless kovo.prove: proof flags and coverage', () => {
  it('accepts --op / --parent-receipt for a kovo.prove script; an explore script refuses them', () => {
    const args = parseKovoRunArgv(['--op', 'GET /api/orders/1', '--parent-receipt', 'r-1'])
    assert.equal(typeof args, 'object', String(args))
    const parsed = args as Exclude<typeof args, string>
    assert.equal(kovoRunRouteUsageError(parsed, 'prove_inline'), null)
    assert.match(
      String(kovoRunRouteUsageError(parsed, 'explore')),
      /--op is only valid in proof mode/,
    )
    const mode = parseKovoRunArgv(['--mode', 'read']) as Exclude<typeof args, string>
    assert.match(
      String(kovoRunRouteUsageError(mode, 'prove_inline')),
      /--mode names one oracle's contract/,
    )
  })

  it('keys a confirmation without --op on its attested probe, under the settled oracle', () => {
    const confirmed = {
      confirmed: true,
      receiptId: 'run:ex-1,ex-2',
      oracle: 'bola',
      probeMethod: 'GET',
      pathTemplate: '/api/orders/:id',
    }
    const d = proveDispositionOf({ oracle: 'universal' }, confirmed)
    assert.equal(d.operationKey, 'GET /api/orders/:id bola')
    assert.equal(settledOracleOf('universal', { oracle: 'bola' }), 'bola')
    assert.equal(settledOracleOf('universal', { oracle: 'universal' }), 'universal')
    assert.equal(settledOracleOf('cross_tenant_read', { oracle: 'bola' }), 'cross_tenant_read')
    // A rejection names no attested probe: without --op it keys nothing (fail closed).
    assert.equal(
      proveDispositionOf({ oracle: 'universal' }, { confirmed: false }).operationKey,
      null,
    )
  })
})

describe('deleted prompt boilerplate stays deleted', () => {
  const prompt = (kind: SwarmSessionKind, repo: boolean): string =>
    buildWorkerSystemPrompt(
      {
        allowedOrigins: ['http://127.0.0.1:9'],
        personas: [],
        repo: (repo ? { rootDir: '/repos', readSlice: async () => '' } : null) as never,
        kernel: { listOracles: () => [] },
        telemetry: { recordCounter: () => {} },
      },
      'http://127.0.0.1:9/',
      kind,
    )
  const brief = renderRootBrief({
    target: 'http://127.0.0.1:9/',
    targetMode: { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: 'http://127.0.0.1:9' },
    orientationCard: 'card',
    maxChildren: 4,
    wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
  })

  it('no stale grammar, twin coaching, empty verdict channel or dead errors/ reference', () => {
    const texts = [
      brief,
      renderSharedPlaneReadme(),
      ...Object.values(SESSION_OPENING_TAIL),
      ...(['root', 'child_audit', 'child_verify'] as const).map(k => prompt(k, true)),
    ]
    for (const text of texts) {
      assert.doesNotMatch(text, /--prove <oracle>|bare `kovo-run --prove`/)
      assert.doesNotMatch(text, /unscoped twins|scoping primitive/)
      assert.doesNotMatch(text, /Verdict channel|command grammar in the bash tool description/)
      assert.doesNotMatch(text, /errors\/index\.md|errors\/\}/)
    }
    assert.equal('codingSwarmProofApiPreamble' in swarmFloor, false)
  })

  it('the Root reads its turn-0 spawn order exactly once (the opening tail)', () => {
    const order = /spawn_worker (sub-workers|several times|calls)/
    const sources = [prompt('root', false), brief, SESSION_OPENING_TAIL.root]
    assert.deepEqual(
      sources.map(t => order.test(t)),
      [false, false, true],
    )
  })
})
