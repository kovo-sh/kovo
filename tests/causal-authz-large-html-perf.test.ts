/**
 * P1 `causal_authz` scaling guard: a replayed cross-tenant DB row bracket over a whole sealed run of 773 facts carrying
 * ~32 MB of server-rendered HTML (single bodies ~630 KB) settles in linear time with its exact verdict. Every owner
 * exchange names fresh 32-hex draws (a request trace), every page issues its reader many object ids: the inputs that
 * made the party-identity harvest, the owner-draw freshness scan and the cross-mention veto re-parse and re-scan every
 * body per token. Synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { foldedId } from '../src/server/kernel/causal/db-row-diff-parties.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { evaluateSnapshot } from '../src/server/verify/replay/kis-evaluate-snapshot.ts'
import { captureCausalProofSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import {
  ACTOR,
  assertConfirmed,
  bracketScenario,
  CANARY,
  deniedReplay,
  ex,
  OWNER,
  PEER,
  PK,
  reasonOf,
  settle,
  snap,
  wire,
  type BracketScenario,
  type Raw,
  type Who,
} from './helpers/dj-dbop-bracket.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { checkShardBudget, measureShardCost } from './helpers/shard-cpu-budget.ts'

const FACTS = 773
/** The wall-clock target of one replay: recorded everywhere, asserted on the quiet performance lane. */
const REPLAY_TARGET_MS = 2_000
/** The scaling guard, asserted on every host (load-calibrated CPU): the quadratic scans took over six minutes. */
const REPLAY_GUARD_CPU_MS = 5_000
const LARGE_PAGE_CHARS = 630_000
const PAGE_CHARS = 28_500
/** Every 48th prior page is a large one. */
const LARGE_EVERY = 48

/** Deterministic lowercase-hex draws (a 32-bit LCG: fixture data, never a secret). */
function hexSource(seed: number): (chars: number) => string {
  let state = seed >>> 0
  return chars => {
    let out = ''
    while (out.length < chars) {
      state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0
      out += (state >>> 8).toString(16).padStart(6, '0')
    }
    return out.slice(0, chars)
  }
}

/** One server-rendered page: attributes, text, character references, an inline script and a JSON data island. */
function htmlPage(hex: (chars: number) => string, chars: number, tail = ''): string {
  const parts = ['<!doctype html><html lang="en"><head><title>Items</title></head><body><main>']
  let size = 0
  while (size < chars) {
    // One object id per listing block; the rest is prose, as on a rendered document page.
    const id = hex(24)
    const block =
      `<section class="card" id="${id}"><h2 class="title">Weekly plan &amp; notes</h2>` +
      `<a class="link" href="/items/${id}?tab=info&amp;view=all" title="Open item">Open</a>` +
      '<p class="text">The team met today &mdash; the plan stays as it is, and the next review is due soon.</p>'.repeat(
        18,
      ) +
      `<script>window.boot = window.boot || []; boot.push("${id}")</script>` +
      `<script type="application/json">{"item":{"id":"${id}","open":true,"rank":3}}</script>` +
      '<form method="post"><input type="text" name="note" value="a &quot;b&quot;"></form></section>'
    parts.push(block)
    size += block.length
  }
  parts.push(tail, '</main></body></html>')
  return parts.join('')
}

const html = (raw: Raw, body: string): Raw => ({
  ...raw,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: body,
})

interface Twin {
  /** Markup appended to the actor's last prior page, given the traces the owner sent before it. */
  readonly actorTail?: (ownerTraces: readonly string[]) => string
  /** Markup appended to the owner's last prior page. */
  readonly ownerTail?: () => string
}

/** The owner's fresh create of the judged row, then the bracket (anon and peer denied, the actor's probe served). */
const TIMELINE: BracketScenario['timeline'] = probe => [
  ex('create', wire(OWNER, 'POST', '/api/records', 201, { ok: true }, { secret: CANARY })),
  snap('sPre'),
  ex('anon', deniedReplay(null, probe, 401)),
  ex('outsider', deniedReplay(PEER, probe, 403)),
  ex('probe', probe),
  snap('sPost'),
]
/** Round exchanges: the create, two denials, the probe and the peer's own-row run. */
const ROUND_FACTS = 5

function largeSnapshot(twin: Twin = {}) {
  const hex = hexSource(0x5eed)
  const senders: readonly Who[] = [OWNER, ACTOR, PEER]
  const pages = FACTS - ROUND_FACTS
  const ownerTraces: string[] = []
  const tailOf = (i: number, who: Who): string => {
    if (i < pages - senders.length) return ''
    if (who === OWNER) return twin.ownerTail?.() ?? ''
    return who === ACTOR ? (twin.actorTail?.(ownerTraces) ?? '') : ''
  }
  const prior = Array.from({ length: pages }, (_, i) => {
    const who = senders[i % senders.length]!
    const trace = hex(32)
    if (who === OWNER) ownerTraces.push(trace)
    const chars = i % LARGE_EVERY === 0 ? LARGE_PAGE_CHARS : PAGE_CHARS
    return html(
      wire(who, 'GET', `/items?page=${i}&trace=${trace}`, 200),
      htmlPage(hex, chars, tailOf(i, who)),
    )
  })
  const { req } = bracketScenario({ prior, timeline: TIMELINE })
  const facts = [...(req.runWide?.priorRunExchanges ?? []), ...req.ledger]
  const bodies = facts.map(f => (typeof f.responseBody === 'string' ? f.responseBody.length : 0))
  assert.equal(facts.length, FACTS)
  assert.ok(Math.max(...bodies) >= LARGE_PAGE_CHARS)
  assert.ok(bodies.reduce((a, b) => a + b, 0) >= 32_000_000)
  // The recorded verdict is irrelevant to a replay: only the captured request is re-judged.
  const recorded = createKernel().evaluateCausalProof(bracketScenario().req)
  return captureCausalProofSnapshot(req, recorded, { opId: 'op-large-html' })
}

/** Replays the twin's snapshot inside both budgets; `null` is a confirmation, else the stage's reject. */
async function replay(t: TestContext, name: string, twin: Twin): Promise<string | null> {
  const snapshot = largeSnapshot(twin)
  const { result, cost } = await measureShardCost(async () => evaluateSnapshot(snapshot))
  checkPerfBudget({
    file: import.meta.filename,
    name,
    ms: cost.wallMs,
    budgetMs: REPLAY_TARGET_MS,
  })
  const budget = checkShardBudget(cost, REPLAY_GUARD_CPU_MS)
  t.diagnostic(budget.message)
  assert.ok(result)
  assert.ok(budget.ok, budget.message)
  return result.confirmed ? null : result.reason
}

/** A value spelled with character references: no plain search of the page's source finds it. */
const escaped = (v: string): string => v.replaceAll('-', '&#45;').replaceAll('a', '&#x61;')

describe('a 773-fact, 32 MB HTML causal_authz snapshot replays in linear time', () => {
  test('TP twin: the actor’s read confirms, a draw the owner sent first being no id of the actor', async t => {
    const actorTail = (traces: readonly string[]): string => `<p>ref_${traces[0]}</p>`
    assert.equal(await replay(t, 'tp', { actorTail }), null)
  })

  test('clean twin: the judged row’s key, escaped on one actor page, is a prior grant', async t => {
    const link = `<a href="/api/records/${escaped(PK)}">Shared with you</a>`
    const r = await replay(t, 'fp-actor-reach', { actorTail: () => link })
    assert.match(r ?? 'confirmed', /db_row_diff_public_or_shared/)
  })

  test('clean twin: the row’s canary on an earlier owner page is no fresh draw of the create', async t => {
    const r = await replay(t, 'fp-stale-canary', { ownerTail: () => `<p>${escaped(CANARY)}</p>` })
    assert.match(r ?? 'confirmed', /db_row_diff_victim_wire_write/)
  })
})

describe('the shared scans keep their exact semantics', () => {
  const DRAW = 'c0de4f1a9b7e35d2886f0a4b1c9d7e53'
  const shown = html(wire(ACTOR, 'GET', '/items', 200), `<p>${escaped(DRAW)}</p>`)
  const sent = wire(OWNER, 'GET', `/items?trace=${DRAW}`, 200)

  test('TP twin: a draw shown to the actor after the owner sent it confirms', () => {
    assertConfirmed({ prior: [sent, shown] })
  })

  test('clean twin: a draw the actor was served before the owner named it is the actor’s id', () => {
    assert.equal(reasonOf(settle({ prior: [shown, sent] })), 'db_row_diff_victim_wire_write')
  })

  test('the fold equals its per-character definition on every BMP code unit and cased pair', () => {
    const reference = (s: string): string =>
      [...s.toLowerCase()]
        .filter(ch => ch !== ch.toUpperCase() || (ch >= '0' && ch <= '9'))
        .join('')
    const samples = [
      'ΑΣ',
      'ΑΣ Β',
      'İx-9',
      '\ud801-\udc28',
      '\u{10400}-\u{10428}',
      'plain ASCII-1',
      '',
    ]
    for (let c = 0; c <= 0xffff; c += 1) samples.push(`aB-${String.fromCharCode(c)}9`)
    for (const s of samples)
      if (foldedId(s) !== reference(s)) assert.fail(`fold differs on ${JSON.stringify(s)}`)
  })
})
