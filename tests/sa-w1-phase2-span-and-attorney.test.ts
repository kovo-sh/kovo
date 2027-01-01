/**
 * Rung-1 (<5s, no Docker, no real LLM): the post-loop review's span-claim check and reviewer recovery.
 *
 * The span check reads the class's own scope, a refuted steelman, a `#[...]` attribute line and a structured
 * contradiction list; citations keep the mount prefix `rg` prints; the reviewer survives a cut-off or text-only turn.
 * The reviewer cases run the real `bindPinnedRepoReviewer` (store, git intake, turn driver, provider transport) against
 * a loopback `/v1/responses` server: only the model and the container exec boundary are stand-ins.
 */
import { UNWATCHED_FACT_CHECK } from '../src/server/observability/post-loop-verdict-records.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import {
  brandPhase1AbortSignal,
  brandPhase2AbortSignal,
} from '../src/server/core/lifecycle/phase-signals.ts'
import { livePhase2Signal, repoPath } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { prepareCalls, serverResponseSink, writeSseReply } from '../scripts/lib/synth-llm/wire.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { SWARM_EMPTY_RESPONSE_RETRIES } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import { bindPinnedRepoReviewer } from '../src/server/orchestration/pinned-repo-reviewer.ts'
import { judgedSpanClaimMessagesOf } from '../src/server/orchestration/run-session-span-claims.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { NOTHING_OMITTED } from '../src/server/verify/policy-corroboration/omitted-exchange-tools.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  maskedSpanText,
  pinRepoIntake,
  verifyCitedSpans,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_SYSTEM_PROMPT,
  type SpanClaimCheckInput,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { synthProfile } from './helpers/synth-turn-driver.ts'
import { BARE_PROBE } from './helpers/review-offer.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { stubWorkerBackend, stubWorkerSession } from './helpers/worker-backend-stub.ts'

const flat = (text: string): string => text.replace(/\s+/g, ' ')
const ESTABLISHES_CHECK = 'no cited span holds executable code that establishes the check;'

const CONTROLLER = [
  '<?php',
  'class KeysController {',
  "  #[IsGranted('ROLE_OWNER')] // owners only",
  '  public function rotate($id) { return $this->keys->rotate($id); }',
  '  /*',
  "  #[IsGranted('ROLE_ADMIN')]",
  '  */',
  '}',
  '',
].join('\n')

async function pinned(t: TestContext): Promise<PinnedRepo> {
  const dir = storeScratchDir('kovo-sa-w1-')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  for (const [path, text] of Object.entries({
    'src/Keys.php': CONTROLLER,
    'repos/src/Keys.php': '// a different file\n',
    '.env': 'KEY=fixture\n',
  })) {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      { stdio: 'ignore' },
    )
  git('init', '-q')
  git('add', '-f', '.')
  git('commit', '-qm', 'fixture')
  const pin = await pinRepoIntake(repo, join(dir, 'pins'), livePhase2Signal())
  assert.ok(pin.kind === 'pinned', JSON.stringify(pin))
  return pin.repo
}

const INPUT: SpanClaimCheckInput = {
  review: { kind: 'sealed_effect', probe: BARE_PROBE },
  violationCase: 'The query string reaches the raw statement.',
  steelmanDefense: 'The driver might escape it; the cited call does not.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_read_restricted',
  requirementBasis: 'executable_production_code',
  kind: 'conviction',
  effectDataClass: 'metadata',
  readImpact: 'settled_by_wire',
  citedSpans: [],
}

describe('span-claim prompt', () => {
  test('F-01: a conviction must cite code that establishes the check', () => {
    assert.ok(flat(SPAN_CLAIM_SYSTEM_PROMPT).includes(ESTABLISHES_CHECK))
  })

  test('F-02: a refuted steelman is no contradiction; a factual concession still is', () => {
    const prompt = flat(SPAN_CLAIM_SYSTEM_PROMPT)
    assert.match(prompt, /a hypothetical defense it raises and the CITED SPANS refute is NOT a/)
    assert.match(prompt, /steelmanDefense concedes the executed branch is a deliberate open over/)
    assert.match(prompt, /Only its factual concession that a real guard/)
  })
})

test('F-11: a guard attribute is shown tagged, never live; a commented-out one stays masked', async t => {
  const repo = await pinned(t)
  const span = { path: repoPath('src/Keys.php'), startLine: 3, endLine: 6 }
  const lines = maskedSpanText(LEXICAL_SPAN_LIVENESS, repo, span).split('\n')
  assert.equal(lines[0], "  #[IsGranted('ROLE_OWNER')] [attribute or comment] [masked]")
  assert.deepEqual(lines.slice(2), ['[masked]', '[masked]'])
  assert.equal(LEXICAL_SPAN_LIVENESS.liveLines('src/Keys.php', CONTROLLER)[2], false)
  const [alone] = verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, [{ ...span, endLine: 3 }])
  assert.ok(alone!.kind === 'rejected' && alone!.reason === 'prose_only')
  assert.match(flat(SPAN_CLAIM_SYSTEM_PROMPT), /but alone it never establishes a restriction/)
})

test('F-11: a Rust attribute and a wrapped operand are shown untagged; prose stays masked', () => {
  const shown = (path: string, text: string) => LEXICAL_SPAN_LIVENESS.maskedLines(path, text)
  const rust = ['#![allow(dead_code)]', '#[protect("ROLE_ADMIN")]', '// #[attr]', 'fn f() {}']
  assert.deepEqual(shown('src/keys.rs', rust.join('\n')), [rust[0], rust[1], '[masked]', rust[3]])
  assert.deepEqual(shown('src/keys.rs', '#[protect("A")] // why'), ['#[protect("A")] [masked]'])
  assert.deepEqual(shown('app/keys.py', '#[note]'), ['#[note] [attribute or comment]'])
  assert.deepEqual(shown('src/Keys.php', '# comment\n// #[attr]'), ['[masked]', '[masked]'])
  const call = ['authorize(', '  user,', "  'project:delete'", ')']
  assert.deepEqual(shown('src/keys.ts', call.join('\n')), call)
  assert.deepEqual(shown('src/keys.ts', "'use strict'\nf()"), ['[masked]', 'f()'])
  const py = 'def f(user):\n    "Owners only."\n    return 1'
  assert.deepEqual(shown('app/keys.py', py), ['def f(user):', '[masked]', '    return 1'])
})

test('F-12: contradictions are a list; any entry beside consistent, or a malformed list, fails closed', () => {
  const decode = (contradictions: unknown, verdict: string) =>
    decodeSpanClaimReport(JSON.stringify({ contradictions, verdict }), () => ['  #[IsGranted]'])
  const entry = {
    claim: 'line 3 has no guard',
    opposingQuote: '#[IsGranted]',
    line: 'src/Keys.php:3',
  }
  assert.deepEqual(decode([], 'consistent'), { kind: 'consistent' })
  for (const verdict of ['consistent', 'contradicted'])
    assert.deepEqual(decode([entry], verdict), {
      kind: 'contradicted',
      detail: 'line 3 has no guard -> src/Keys.php:3: #[IsGranted]',
    })
  for (const malformed of ['', 'None', null])
    assert.equal(decode(malformed, 'consistent').kind, 'decode_failed', JSON.stringify(malformed))
  // An entry of another shape quotes nothing that can be checked: asked again, never read as consistent.
  for (const malformed of [['x'], [{ claim: 'x' }], [{ ...entry, extra: 1 }]])
    for (const verdict of ['consistent', 'contradicted'])
      assert.equal(decode(malformed, verdict).kind, 'decode_failed', JSON.stringify(malformed))
})

test('NA-02: one mount prefix is dropped; every escape still fails closed', async t => {
  const repo = await pinned(t)
  const check = (path: string) =>
    verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, [{ path, startLine: 4, endLine: 4 }])[0]!
  for (const path of ['src/Keys.php', '/repos/src/Keys.php', './src/Keys.php']) {
    const got = check(path)
    assert.ok(got.kind === 'verified', path)
    assert.equal(got.span.path, 'src/Keys.php')
  }
  for (const path of [
    '/repos/../etc/passwd',
    '/repos/',
    '/repos//etc/passwd',
    '/repos/repos/../src/Keys.php',
    '/repos/./src/Keys.php',
    '/repos/.env',
    './../etc/passwd',
    './',
    './/etc/passwd',
    '../etc/passwd',
    '/etc/passwd',
    'src/../src/Keys.php',
    'src\\Keys.php',
    '/repos/src\\Keys.php',
    '/repos/src/Keys.php\0',
    '',
  ]) {
    const got = check(path)
    assert.ok(got.kind === 'rejected' && got.reason === 'path_escape', JSON.stringify(path))
  }
})

type WireBody = {
  readonly tool_choice?: unknown
  readonly input: readonly { readonly role?: string; readonly content?: unknown }[]
}
type Reply = {
  readonly text?: string
  readonly call?: string
  readonly fault?: Parameters<typeof writeSseReply>[2]
}
type Answer = (body: WireBody, call: number, res: ServerResponse) => Reply | 'answered'

/** The real reviewer over a pinned repo, its model scripted behind a loopback `/v1/responses` server. */
async function reviewerOver(t: TestContext, answer: Answer) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  const bodies: WireBody[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as WireBody
      const seq = bodies.push(body) - 1
      const reply = answer(body, seq, res)
      if (reply === 'answered') return
      const calls = reply.call === undefined ? [] : [{ name: reply.call, arguments: REPORT }]
      const wire = {
        responseId: `resp_${seq}`,
        model: 'kovo-synth',
        text: reply.text ?? '',
        calls: prepareCalls(calls, seq),
        usage: { input: 10, output: 5, cached: 0 },
      }
      void writeSseReply(serverResponseSink(res), wire, reply.fault, {
        sleep: async () => undefined,
      })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`
  const dir = storeScratchDir('kovo-sa-w1-store-')
  const storage = openPrimedStore(dir)
  const repo = await pinned(t)
  const { runId } = await setupApprovedRun(storage, { budgetUsd: 10 })
  const signal = new AbortController().signal
  const backend = stubWorkerBackend({ openSession: async () => stubWorkerSession() })
  const profile = synthProfile({ baseUrlFor: () => baseUrl } as never, 's', 'synth', 100)
  const bound = bindPinnedRepoReviewer({
    timeline: UNRECORDED_REVIEW,
    session: {
      run: storage.run(runId),
      assignment: { id: 'w-sa-w1' } as never,
      secrets: [],
      turnSource: 'llm',
      graph: {
        storage,
        signal: brandPhase1AbortSignal(signal),
        backend,
        profiles: [profile],
        runtime: liveHostRuntime,
      },
    },
    config: { kind: 'run_pool' },
    repo,
    leadCount: 1,
    signal: brandPhase2AbortSignal(signal),
    deadlineMs: Date.now() + 600_000,
    expireWallIfDue: () => undefined,
    maxWallMs: 600_000,
    reviewerId: 'tier2-attorney',
    sandboxCloseFailedEvent: 'policy.tier2_judged.sandbox_close_failed',
  })
  assert.ok(bound.kind === 'bound', JSON.stringify(bound))
  t.after(async () => {
    await bound.close()
    server.closeAllConnections()
    server.close()
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const review = async () =>
    await bound.review<'verdict' | 'unfinished'>(
      {
        leadId: 'lead-1',
        system: 'Review the source.',
        caseFile: 'One case.',
        priorBodies: [],
        ...NOTHING_OMITTED,
        verdictTool: {
          name: 'submit_verdict',
          description: 'Submit.',
          parameters: { type: 'object', properties: {} },
        },
      },
      {
        submit: () => ({ kind: 'accepted', end: 'verdict' }),
        turnEnded: () => undefined,
        exchangeRead: () => undefined,
        unfinished: () => 'unfinished',
      },
      signal,
    )
  return { bodies, review, spanCheck: () => bound.spanClaimsOf(judgedSpanClaimMessagesOf), signal }
}

const REPORT = { contradictions: [], verdict: 'consistent' }
/** The host notices one request carries, oldest first. */
const noticesOf = (body: WireBody): string[] =>
  body.input
    .filter(m => m.role === 'user')
    .map(m => JSON.stringify(m.content))
    .filter(text => text.includes('[host notice]'))

describe('F-13: the reviewer recovers from a turn without a tool call', () => {
  test('replies cut at the output ceiling continue, and do not spend the text-only notice', async t => {
    const cut: Reply = { text: 'The handler', fault: { kind: 'incomplete_truncated' } }
    const script: Reply[] = [cut, cut, { text: 'I think so.' }, { call: 'submit_verdict' }]
    const run = await reviewerOver(t, (_body, n) => script[n]!)
    assert.equal(await run.review(), 'verdict')
    assert.equal(run.bodies.length, 4)
    const notices = noticesOf(run.bodies[3]!)
    assert.equal(notices.length, 3)
    assert.match(notices[0]!, /cut off at the output-token limit/)
    assert.match(notices[1]!, /cut off at the output-token limit/)
    assert.match(notices[2]!, /Call bash to keep reading or submit_verdict/)
    assert.doesNotMatch(notices[2]!, /VIOLATED|INTENTIONALLY|INSUFFICIENT/)
  })

  test('a model that only ever gets cut off ends unfinished after the registered streak', async t => {
    const run = await reviewerOver(t, () => ({
      text: 'The handler',
      fault: { kind: 'incomplete_truncated' },
    }))
    assert.equal(await run.review(), 'unfinished')
    assert.equal(run.bodies.length, SWARM_EMPTY_RESPONSE_RETRIES + 1)
  })

  test('the second text-only turn ends the review without a verdict', async t => {
    const run = await reviewerOver(t, () => ({ text: 'It looks open.' }))
    assert.equal(await run.review(), 'unfinished')
    assert.equal(run.bodies.length, 2)
    assert.equal(noticesOf(run.bodies[1]!).length, 1)
  })
})

describe('F-12: the span check asks for a tool call on the wire', () => {
  test('`required` reaches the provider', async t => {
    const run = await reviewerOver(t, () => ({ call: 'report_span_check' }))
    const check = run.spanCheck()
    const finding = await check.verify(INPUT, run.signal, UNWATCHED_FACT_CHECK)
    assert.deepEqual(finding, { kind: 'consistent' })
    assert.deepEqual(
      run.bodies.map(b => b.tool_choice),
      ['required'],
    )
  })

  test('a provider that refuses a forced choice is asked again without it, then never forced', async t => {
    const refusal = { error: { message: 'Thinking mode does not support this tool_choice' } }
    const run = await reviewerOver(t, (body, _n, res) => {
      if (body.tool_choice === undefined) return { call: 'report_span_check' }
      res.writeHead(400, { 'content-type': 'application/json' }).end(JSON.stringify(refusal))
      return 'answered'
    })
    const check = run.spanCheck()
    for (const input of [INPUT, { ...INPUT, steelmanDefense: 'The driver escapes it.' }])
      assert.deepEqual(await check.verify(input, run.signal, UNWATCHED_FACT_CHECK), {
        kind: 'consistent',
      })
    assert.deepEqual(
      run.bodies.map(b => b.tool_choice),
      ['required', undefined, undefined],
    )
  })
})
