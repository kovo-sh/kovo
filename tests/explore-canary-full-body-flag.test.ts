/**
 * Full-body foreign-canary flag for explore previews: an explore exchange's preview is clipped to `previewBytes`, so a
 * host-minted canary owned by ANOTHER persona sitting deeper in the response body (e.g. byte 1946 of a 3200 B body)
 * must still surface as a compact `[foreign-canary-hit: ...]` host annotation. A marker the exchange's own request
 * echoed, the actor's own canary, and canary-free bodies are never flagged.
 *
 * Defensive QA verification only: every exchange is a benign in-memory fixture (no network, no real credentials).
 */
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { renderExploreRun } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import {
  type ExploreRecordedExchange,
  type ProveExploreExchange,
  summarizeExploreExchange,
} from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  ownedPersonaCanariesOf,
  type OwnedPersonaCanary,
} from '../src/server/verify/coding-prove/prove-explore-foreign-canary.ts'
import { PROVE_SCRIPT_IO_BUDGETS } from '../src/server/verify/coding-prove/prove-io-budgets.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const CANARY = 'kovo_tc_benign_marker_7d1e2a9c'
const HANDLE = '$mint_alice_1'
const AUTH_SENTINEL = 'tok-sentinel-bob-auth-91c3e5'
const ALICE: OwnedPersonaCanary = {
  source: 'round_mint',
  handle: HANDLE,
  plaintext: CANARY,
  ownerPersona: 'alice',
  outrankedBy: new Set(),
}
const BODY_BYTES = 3200
const HIT_OFFSET = 1946

/** A 3200 B ASCII body with `marker` at byte 1946 (far past the 1024 B preview). */
function bodyWith(marker: string): string {
  const head = `{"items":[{"pad":"${'a'.repeat(HIT_OFFSET - 18)}`
  return `${head}${marker}`.padEnd(BODY_BYTES - 4, 'b') + '"}]}'
}

function exchange(overrides: Partial<ExploreRecordedExchange> = {}): ExploreRecordedExchange {
  return {
    exchangeId: 'x1',
    actorPersona: 'bob',
    method: 'GET',
    origin: 'http://app-a.test',
    pathAndQuery: '/api/items',
    status: 200,
    requestBody: undefined,
    requestHeaders: { authorization: `Bearer ${AUTH_SENTINEL}` },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: bodyWith(CANARY),
    ...overrides,
  }
}

/** The host mint scrub: plaintext -> handle (what `scrubMintedSecretsFromBody` does). */
const scrub = (t: string) => t.split(CANARY).join(HANDLE)

function summarize(ex: ExploreRecordedExchange, canaries = [ALICE]) {
  return summarizeExploreExchange(ex, scrub, undefined, undefined, new Set(), canaries)
}

function table(ex: ReturnType<typeof summarize>): string {
  return renderExploreRun('r1', {
    ok: true,
    exitCode: 0,
    consoleLines: [],
    notes: [],
    exchanges: [ex],
    browserExchanges: 0,
    autoSettle: NO_AUTO_SETTLE,
  })
}

describe('explore foreign-canary full-body flag', () => {
  test('(a) a foreign canary at byte 1946 of a 3200 B body is flagged past the clipped preview', () => {
    const ex = exchange()
    assert.equal(Buffer.byteLength(ex.responseBody), BODY_BYTES)
    assert.equal(ex.responseBody.indexOf(CANARY), HIT_OFFSET)
    const summary = summarize(ex)
    assert.ok(!summary.preview.includes(HANDLE), 'the hit sits past the clipped preview')
    assert.deepEqual(
      summary.foreignCanaryHits.map(h => [h.source, h.persona, h.offset]),
      [['round_mint', 'alice', HIT_OFFSET]],
    )
    const snippet = summary.foreignCanaryHits[0]!.snippet
    assert.ok(snippet.includes(HANDLE) && !snippet.includes(CANARY), snippet)
    const side = PROVE_SCRIPT_IO_BUDGETS.canaryHitContextBytes
    assert.ok(Buffer.byteLength(snippet) <= 2 * side + HANDLE.length, snippet)
    const rendered = table(summary)
    const lines = rendered.split('\n').filter(l => l.includes('[foreign-canary-hit:'))
    assert.equal(lines.length, 1, rendered)
    assert.match(
      lines[0]!,
      /\[foreign-canary-hit: persona=alice offset=1946 snippet="[^"\n]*\$mint_alice_1[^"\n]*"\]/,
    )
    assert.ok(!rendered.includes(CANARY) && !rendered.includes(AUTH_SENTINEL), rendered)
  })

  test('(b) a marker the exchange itself sent (body, URL or header) is a self-reflection, never a hit', () => {
    for (const echo of [
      { requestBody: JSON.stringify({ note: CANARY }) },
      { pathAndQuery: `/api/items?q=${encodeURIComponent(CANARY)}` },
      { requestHeaders: { 'x-note': CANARY } },
    ]) {
      const summary = summarize(exchange(echo))
      assert.deepEqual(summary.foreignCanaryHits, [], JSON.stringify(echo))
    }
  })

  test("(c) the actor's own canary is not foreign; an unattributed mint has no owner to flag", () => {
    assert.deepEqual(summarize(exchange({ actorPersona: 'alice' })).foreignCanaryHits, [])
    const owned = ownedPersonaCanariesOf(
      [
        { handle: HANDLE, plaintext: CANARY },
        { handle: '$mint_2', plaintext: 'kovo_tc_other', ownerPersona: 'carol' },
      ],
      [],
    )
    assert.deepEqual(owned, [
      {
        source: 'round_mint',
        handle: '$mint_2',
        plaintext: 'kovo_tc_other',
        ownerPersona: 'carol',
        outrankedBy: new Set(),
      },
    ])
    assert.deepEqual(summarize(exchange(), owned).foreignCanaryHits, [])
  })

  test('(d) a body without any foreign canary renders exactly as before', () => {
    const ex = exchange({ responseBody: bodyWith('plain_reference_value') })
    const flagged = summarize(ex)
    const baseline = summarizeExploreExchange(ex, scrub)
    assert.deepEqual(flagged, baseline)
    assert.deepEqual(flagged.foreignCanaryHits, [])
    assert.equal(table(flagged), table(baseline))
    assert.ok(!table(flagged).includes('foreign-canary-hit'))
  })

  test('real host explore round: bob reading alice-owned victimCanary deep in a body is flagged', async () => {
    const stored: string[] = []
    const target = 'http://127.0.0.1:9'
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'explore-foreign-canary',
      targetOrigin: target,
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
        { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: async (_persona, req) => {
        if (req.method === 'POST') {
          stored.push(String(JSON.parse(String(req.body)).note))
          return { status: 201, headers: { 'content-type': 'application/json' }, body: '{"id":1}' }
        }
        return {
          status: 200,
          headers: {} as Record<string, string>,
          body: bodyWith(stored.at(-1) ?? ''),
        }
      },
    })
    const out = await host.runExploreScript({
      script: [
        "const c = kovo.mint('victimCanary')",
        "await kovo.user('alice').fetch('/api/items', { method: 'POST', json: { note: c } })",
        "await kovo.user('bob').fetch('/api/items')",
      ].join('\n'),
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const rows: readonly ProveExploreExchange[] = out.exchanges
    const [write, read] = rows
    assert.deepEqual(write!.foreignCanaryHits, [], 'alice echoing her own write is never a hit')
    assert.deepEqual(
      read!.foreignCanaryHits.map(h => [h.persona, h.offset]),
      [['alice', HIT_OFFSET]],
    )
    const rendered = renderExploreRun('r1', out)
    assert.match(
      rendered,
      /#2 bob GET \/api\/items[^\n]*\n {3}\[foreign-canary-hit: persona=alice offset=1946 /,
    )
    assert.ok(!rendered.includes(stored[0]!), 'the canary plaintext never leaves the host')
  })
})
