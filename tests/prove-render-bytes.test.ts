/**
 * PROVE-DX W2 cutover pins (Rung-1, <5s, $0, loopback-free fake wire):
 *   (1) a live prove-host rejection shaped like the Run-2 rejections whose 4-way duplicated v1 JSON spilled (synthetic
 *       fill: 24 recorded exchanges, settlement + host-fact hint lines, console output in both rounds) renders as
 *       compact plain text strictly below `DEFAULT_SHELL_INLINE_BYTES` (inline, never spilled), header line 1, and
 *       `--json` prints its canonical v2 document;
 *   (2) a typed witness family renders as its raw typed fact (`why: fact <kind> key=value ...`), never a
 *       `/kovo-sdk/errors` card or `docs:` pointer (text and `--json`);
 *   (3) a `WorkerSession` checkpoint reset starts a fresh recipe-card set, while the run-wide repeat counter survives;
 *   (4) zero `CLEAN_TWIN_ENFORCED` / `'pivot:'` / `DENIED_STATUSES` literals remain in `src/`.
 */
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/worker-loop.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DEFAULT_SHELL_INLINE_BYTES } from '../src/server/core/budgets/run-safety-budgets-shell.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { parseProveHeader } from '../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { WorkerSession } from '../src/server/engine/coding-swarm/worker-checkpoint.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { proveReq } from './helpers/prove-render-req.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const bytes = (text: string): number => Buffer.byteLength(text, 'utf8')

/** Synthetic Run-2 spill shape: many recorded steps and console output in a rejected 2-round tenancy proof. */
const SPILL_SCRIPT = [
  "await kovo.setup(() => kovo.user('alice').fetch('/notes', { method: 'POST', json: { t: 1 } }))",
  'for (let i = 0; i < 22; i++) {',
  "  const r = await kovo.user('bob').fetch(`/notes/${i}?page=${i}`)",
  "  console.log('step', i, r.status, JSON.stringify({ seen: Object.keys(r.json ?? {}) }))",
  '}',
  "const r = (await kovo.probe(() => kovo.user('bob').fetch('/notes/7'))).probe",
].join('\n')

async function liveSpillRejection(): Promise<ProofScriptOutcome> {
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'prove-render-bytes',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't2', role: 'user', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => ({
      status: req.method === 'GET' && new URL(req.url).pathname === '/notes/7' ? 403 : 200,
      headers: { 'content-type': 'application/json' },
      body: '{"id":7,"title":"n","owner":"t1","items":[{"a":1},{"b":2}]}',
    }),
  })
  return host.runProofScript({ oracle: 'tenancy_canary', script: SPILL_SCRIPT })
}

describe('(1) the plain-text verdict of a Run-2 spill-shaped rejection stays inline', () => {
  it('renders strictly below DEFAULT_SHELL_INLINE_BYTES, header first, --json as canonical v2', async () => {
    const out = await liveSpillRejection()
    assert.equal(out.confirmed, false)
    assert.ok((out.timeline?.length ?? 0) >= 23, 'the rejecting round recorded every step')
    const req = proveReq('tenancy_canary', { script: SPILL_SCRIPT, savedSeq: 2 })
    const { text, exitCode } = renderProveRun(req, out, new KovoRunRecipeCards())
    assert.equal(exitCode, 1)
    assert.ok(bytes(text) < DEFAULT_SHELL_INLINE_BYTES, `plain text ${bytes(text)} B`)
    const lines = text.split('\n')
    assert.notEqual(parseProveHeader(lines[0]!), null, lines[0])
    assert.ok(lines.includes('timeline:'))
    assert.ok(lines.includes('frame:'), 'the probe call site is careted')
    assert.equal(lines.at(-1), 'saved: /kovo-scratch/exchanges/p2.{js,out,json}')
    assert.equal(text.includes('\u001b'), false, 'ANSI-free')

    const json = renderProveRun({ ...req, output: 'json' }, out, new KovoRunRecipeCards()).text
    const doc = JSON.parse(json) as { version: number; header: string; timeline: unknown[] }
    assert.equal(json, JSON.stringify(doc, null, 2), 'canonical pretty JSON')
    assert.equal(doc.version, 2)
    assert.equal(doc.header, lines[0])
    assert.equal(doc.timeline.length, out.timeline?.length)
  })

  it('a confirmed verdict is the CONFIRMED header, its receipt and the saved pointer', () => {
    const confirmed = renderProveRun(
      proveReq('tenancy_canary', { target: '/notes/:id' }),
      { confirmed: true, oracle: 'tenancy_canary', round: 2, receiptId: 'run-1:hx-1,hx-2' },
      new KovoRunRecipeCards(),
    )
    assert.equal(confirmed.exitCode, 0)
    assert.equal(
      confirmed.text,
      'CONFIRMED tenancy_canary r2\nreceipt: run-1:hx-1,hx-2\nsaved: /kovo-scratch/exchanges/p1.{js,out,json}',
    )
  })

  it('a receipt-less confirmation fails closed as a host_receipt rejection, never a CONFIRMED header', () => {
    const r = renderProveRun(
      proveReq('tenancy_canary'),
      { confirmed: true, oracle: 'tenancy_canary', round: 2 },
      new KovoRunRecipeCards(),
    )
    assert.equal(r.confirmed, false)
    assert.equal(r.exitCode, 1)
    assert.match(
      r.text.split('\n')[0]!,
      /^REJECTED \[\w+\] confirmed_without_receipt tenancy_canary r2$/,
    )
  })
})

/** A rejection whose typed witness family is `role_slot_gap` (the core port erases it to its discriminants). */
const roleSlotRejection: ProofScriptOutcome = {
  confirmed: false,
  oracle: 'open_redirect',
  round: 1,
  reasonCode: 'missing_settlement_roles',
  failedStage: 'settlement',
  rejectionFacts: {
    witness: {
      kind: 'typed_fact',
      citation: null,
      fact: {
        kind: 'role_slot_gap',
        origin: 'role_tag',
        missing: ['probe'],
        present: ['control'],
        personaCollisions: [],
      },
    } as { readonly kind: string },
    contractGaps: [],
    truncation: { truncated: false },
  },
}

describe('(2) a typed witness family renders as its raw fact, never an error card', () => {
  it('projects the typed fact verbatim on one why: line; no docs: pointer or card in text or --json', () => {
    const req = proveReq('open_redirect')
    const first = renderProveRun(req, roleSlotRejection, new KovoRunRecipeCards())
    const why = first.text.split('\n').filter(l => l.startsWith('why: fact '))
    assert.equal(why.length, 1, first.text)
    assert.ok(why[0]!.startsWith('why: fact role_slot_gap origin=role_tag '), why[0])
    assert.ok(why[0]!.includes('missing=["probe"]'), why[0])
    assert.equal(first.text.includes('docs: '), false, first.text)
    assert.equal(first.text.includes('/kovo-sdk/errors/'), false, first.text)
    const doc = JSON.parse(
      renderProveRun({ ...req, output: 'json' }, roleSlotRejection, new KovoRunRecipeCards()).text,
    )
    assert.equal(Object.hasOwn(doc, 'docs'), false)
    assert.equal(Object.hasOwn(doc, 'card'), false)
    assert.deepEqual(doc.why.slice(1), [why[0]!.slice('why: '.length)])
  })

  it('a rejection with no typed witness family prints no fact line', () => {
    const untyped = { ...roleSlotRejection, rejectionFacts: undefined }
    const r = renderProveRun(proveReq('open_redirect'), untyped, new KovoRunRecipeCards())
    assert.equal(r.text.includes('why: fact '), false, r.text)
  })
})

function session() {
  const scratchDir = mkdtempSync(join(tmpdir(), 'kovo-recipe-cards-'))
  dirs.push(scratchDir)
  const count = (): void => {}
  const rt = {
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: { recordCounter: count, spendUsd: () => 0, elapsedSec: () => 0 },
    surface: { read: () => null },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: null,
  } as unknown as MinimalSwarmRuntime
  return new WorkerSession({
    o: {
      rt,
      board: new SwarmBoard(() => {}),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'src/api',
      sessionId: 'run:w1',
      scratchDir,
      contextWindow: 10_000,
      role: { kind: 'subworker', duty: 'prover', brief: 'BRIEF' },
    },
    scratch: new WorkerScratch(scratchDir, undefined),
    systemPrompt: 'SYSTEM',
    outputsDir: join(scratchDir, 'outputs'),
    now: () => 0,
    counter: count,
    swarmCounter: count,
    stats: () => ({ turns: 1, toolCalls: 1, spills: 0 }),
    observeRestart: (_reason, restart) => restart(),
  })
}

describe('(3) recipe cards reset with the conversation', () => {
  it('a checkpoint reset starts a fresh recipe set; the repeat counter survives', async () => {
    const s = session()
    await s.open()
    const before = s.recipeCards
    await s.checkpointAndReset('context_overflow')
    const restored = s.recipeCards
    assert.notEqual(restored, before, 'a reset starts a fresh render-card set')
    assert.equal(restored.repeats, before.repeats, 'the run-wide repeat counter survives the reset')
  })
})

describe('(4) legacy diagnostic literals are gone', () => {
  it('no CLEAN_TWIN_ENFORCED, pivot: or DENIED_STATUSES literal remains under src/', () => {
    const pattern = /CLEAN_TWIN_ENFORCED|'pivot:|\bDENIED_STATUSES\b/
    const hits: string[] = []
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const path = join(dir, name)
        if (statSync(path).isDirectory()) walk(path)
        else if (name.endsWith('.ts') && pattern.test(readFileSync(path, 'utf8'))) hits.push(path)
      }
    }
    walk(join(ROOT, 'src'))
    assert.deepEqual(hits, [])
  })
})
