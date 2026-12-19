/**
 * PROVE-DX W2 cutover pins (Rung-1, <5s, $0, loopback-free fake wire):
 *   (1) a live prove-host rejection shaped like the Run-2 rejections whose 4-way duplicated v1 JSON spilled (synthetic
 *       fill: 24 recorded exchanges, settlement + host-fact hint lines, console output in both rounds) renders as
 *       compact plain text strictly below `DEFAULT_SHELL_INLINE_BYTES` (inline, never spilled), header line 1, and
 *       `--json` prints its canonical v2 document;
 *   (2) the first hit of a witness family auto-includes its `/kovo-sdk/errors/<kind>.md` card directly below the
 *       `docs:` pointer; a repeat hit prints the 1-line pointer only;
 *   (3) a `WorkerSession` checkpoint reset re-cards: the fresh conversation gets the full error card again (the old
 *       one left context), while the run-wide repeat counter survives;
 *   (4) zero `CLEAN_TWIN_ENFORCED` / `'pivot:'` / `DENIED_STATUSES` literals remain in `src/`.
 */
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
import { KOVO_SDK_ERROR_DOCS } from '../src/server/verify/coding-prove/kovo-sdk-error-cards/index.ts'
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
  "kovo.bind({ victimSetup: await kovo.http('alice', { method: 'POST', url: '/notes', json: { t: 1 } }) })",
  'for (let i = 0; i < 22; i++) {',
  "  const r = await kovo.http('bob', `/notes/${i}?page=${i}`)",
  "  console.log('step', i, r.status, JSON.stringify({ seen: Object.keys(r.json ?? {}) }))",
  '}',
  "const r = (await kovo.diff({ probe: () => kovo.http('bob', '/notes/7') })).probe",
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

describe('(2) first-hit error card auto-include vs repeat docs pointer', () => {
  it('appends the full card below docs: on the first hit only', () => {
    const cards = new KovoRunRecipeCards()
    const req = proveReq('open_redirect')
    const card = KOVO_SDK_ERROR_DOCS['errors/role_slot_gap.md']!().trimEnd()
    const first = renderProveRun(req, roleSlotRejection, cards)
    assert.deepEqual(first.errorCard, {
      kind: 'first_hit',
      card: 'role_slot_gap',
      text: `${card}\n`,
    })
    const docsLine = 'docs: /kovo-sdk/errors/role_slot_gap.md'
    assert.ok(first.text.includes(`\n${docsLine}\n${card}\nsaved: `), first.text)

    const repeat = renderProveRun(req, roleSlotRejection, cards)
    assert.deepEqual(repeat.errorCard, { kind: 'repeat', card: 'role_slot_gap' })
    const lines = repeat.text.split('\n')
    assert.equal(lines.at(-2), docsLine, 'a repeat hit is the 1-line pointer')
    assert.equal(repeat.text.includes(card.split('\n')[0]!), false)
    assert.ok(bytes(repeat.text) < bytes(first.text))

    const doc = JSON.parse(
      renderProveRun({ ...req, output: 'json' }, roleSlotRejection, cards).text,
    )
    assert.equal(doc.docs, '/kovo-sdk/errors/role_slot_gap.md')
    assert.equal(doc.card, null)
  })

  it('a rejection with no typed witness family points at no card', () => {
    const untyped = { ...roleSlotRejection, rejectionFacts: undefined }
    const r = renderProveRun(proveReq('open_redirect'), untyped, new KovoRunRecipeCards())
    assert.deepEqual(r.errorCard, { kind: 'none' })
    assert.equal(r.text.includes('\ndocs: '), false)
  })
})

function session() {
  const scratchDir = mkdtempSync(join(tmpdir(), 'kovo-error-cards-'))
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
      workerId: 'w1',
      area: 'src/api',
      sessionId: 'run:w1',
      scratchDir,
      contextWindow: 10_000,
      role: { kind: 'child', mode: 'audit', brief: 'BRIEF' },
    },
    scratch: new WorkerScratch(scratchDir, undefined),
    systemPrompt: 'SYSTEM',
    outputsDir: join(scratchDir, 'outputs'),
    now: () => 0,
    counter: count,
    swarmCounter: count,
    stats: () => ({ turns: 1, toolCalls: 1, spills: 0 }),
  })
}

describe('(3) error cards reset with the conversation', () => {
  it('a checkpoint reset re-shows the full card; the repeat counter survives', async () => {
    const s = session()
    await s.open()
    const before = s.recipeCards
    assert.equal(before.errorCardOf(roleSlotRejection).kind, 'first_hit')
    assert.deepEqual(before.errorCardOf(roleSlotRejection), {
      kind: 'repeat',
      card: 'role_slot_gap',
    })
    await s.checkpointAndReset()
    const restored = s.recipeCards
    assert.notEqual(restored, before, 'a reset starts a fresh render-card set')
    assert.equal(restored.repeats, before.repeats, 'the run-wide repeat counter survives the reset')
    const again = restored.errorCardOf(roleSlotRejection)
    assert.equal(again.kind, 'first_hit', 'the fresh conversation never saw the card')
    assert.deepEqual(restored.errorCardOf(roleSlotRejection), {
      kind: 'repeat',
      card: 'role_slot_gap',
    })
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
