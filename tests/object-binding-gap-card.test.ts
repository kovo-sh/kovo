/**
 * OB-W2B Rung-1 guard (<5s, $0, 127.0.0.1 loopback): a `victim_object_binding_missing` tenancy rejection speaks
 * through ONE path, its typed `object_binding_gap` witness and the `/kovo-sdk/errors/object_binding_gap.md` card:
 *   1. a live round whose probe addresses the created object's `key` (not the `id` the create returned) rejects with the
 *      kernel verdict intact (0 FP), carries the typed witness (anchor id shape, candidate vs sent ids), and its `hint`
 *      no longer repeats the facts as the deleted `victim_object_binding_facts:` prose note;
 *   2. the rendered verdict auto-includes the card on the session's first `object_binding_gap` hit and only the
 *      `docs:` pointer on a repeat;
 *   3. the card's repair is pure SDK v2 code (`kovo.users` / `user.fetch` / `kovo.bind` / `kovo.diff`): no v1
 *      `kovo.http`, no `role:` tag, no `adoptRecordedValue`;
 *   4. the rendered card teaches Pattern A (`L0 -> victimSetup -> L1`), Pattern B (query-slot baseline + named outsider
 *      denial) and guards `if (!owner || !outsider)` before any send (the host arms the anonymous control in
 *      `kovo.diff`; small-int id controls are the `small_int_fk_unproven` card's, keeping this card within budget);
 *   5. the cards of host-controlled rounds (tenancy `grant_veto` / `object_binding_gap`, RBAC `role_premise_gap`) never
 *      coach a hand-coded anonymous control: the host synthesizes it, so no `anon` user and no `control:` diff arm.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { GRANT_VETO_CARD } from '../src/server/verify/coding-prove/kovo-sdk-error-cards/grant-veto.ts'
import { OBJECT_BINDING_GAP_CARD } from '../src/server/verify/coding-prove/kovo-sdk-error-cards/object-binding-gap.ts'
import { ROLE_PREMISE_GAP_CARD } from '../src/server/verify/coding-prove/kovo-sdk-error-cards/role-premise-gap.ts'
import { KOVO_SDK_ERROR_DOCS } from '../src/server/verify/coding-prove/kovo-sdk-error-cards/index.ts'
import { proveReq } from './helpers/prove-render-req.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** Items API whose create answers `{ id, key }` only (never echoes the body); reads address the item by `key`. */
async function startItemsApp(): Promise<string> {
  const items = new Map<string, { id: string; key: string; tenant: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return send(res, 403, { error: 'forbidden' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (url.pathname === '/items' && req.method === 'POST') {
      const body = String((JSON.parse(raw || '{}') as { body?: unknown }).body ?? '')
      const created = { id: randomUUID(), key: `k${randomUUID().slice(0, 8)}`, tenant, body }
      items.set(created.key, created)
      return send(res, 201, { id: created.id, key: created.key })
    }
    const item = items.get(url.pathname.split('/')[2] ?? '')
    return item ? send(res, 200, item) : send(res, 404, { error: 'not_found' })
  }
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  return `http://127.0.0.1:${addr.port}`
}

const SCRIPT = `
  const c = kovo.mint('victimCanary');
  const res = await kovo.http('org_a', { method: 'POST', url: '/items', json: { body: c } }); kovo.bind({ victimSetup: res });
  const created = await res.json();
  await kovo.diff({ probe: () => kovo.http('org_b', { method: 'GET', url: '/items/' + created.key }) });
`

/** The live rejection of a probe that addressed the created object's `key`, never the `id` the create returned. */
async function liveBindingMissing(): Promise<ProofScriptOutcome> {
  const rt = await createSeamScanRuntime({
    target: await startItemsApp(),
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script: SCRIPT })
}

const factOf = (out: ProofScriptOutcome): Readonly<Record<string, unknown>> => {
  const w = out.rejectionFacts?.witness as
    | { readonly kind: string; readonly fact?: Readonly<Record<string, unknown>> }
    | null
    | undefined
  assert.equal(w?.kind, 'typed_fact', JSON.stringify(out.rejectionFacts))
  return w!.fact!
}

describe('victim_object_binding_missing: one typed witness + card path', () => {
  it('rejects (kernel verdict intact) with the typed object_binding_gap witness and no prose note', async () => {
    const out = await liveBindingMissing()
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'victim_object_binding_missing', JSON.stringify(out))
    const fact = factOf(out)
    assert.equal(fact['kind'], 'object_binding_gap')
    assert.deepEqual(fact['anchorRootIds'], ['id:string(36):self'])
    const candidates = fact['candidateIds'] as readonly string[]
    const observed = fact['observedIds'] as readonly string[]
    assert.equal(candidates.length, 1, JSON.stringify(fact))
    assert.equal(observed.length, 1, JSON.stringify(fact))
    assert.notEqual(
      candidates[0],
      observed[0],
      'the probe sent an id the create never returned as its id',
    )
    assert.doesNotMatch(
      out.hint ?? '',
      /victim_object_binding_facts|adoptShadowedByMint|probeSegMatch/,
    )
  })

  it('renders the full card on the first hit and the docs pointer alone on a repeat', async () => {
    const out = await liveBindingMissing()
    const cards = new KovoRunRecipeCards()
    const req = proveReq('tenancy_canary')
    const card = KOVO_SDK_ERROR_DOCS['errors/object_binding_gap.md']!()
    const first = renderProveRun(req, out, cards)
    assert.deepEqual(first.errorCard, { kind: 'first_hit', card: 'object_binding_gap', text: card })
    assert.ok(first.text.includes(card.trimEnd()), first.text)
    const repeat = renderProveRun(req, out, cards)
    assert.deepEqual(repeat.errorCard, { kind: 'repeat', card: 'object_binding_gap' })
    assert.ok(repeat.text.includes('docs: /kovo-sdk/errors/object_binding_gap.md'), repeat.text)
    assert.equal(
      repeat.text.includes(OBJECT_BINDING_GAP_CARD.example.trim().split('\n')[0]!),
      false,
    )
  })

  it('the card repair is pure SDK v2 code addressing the created Location / id', () => {
    const { example } = OBJECT_BINDING_GAP_CARD
    assert.doesNotMatch(example, /kovo\.http\(|\brole\s*:|adoptRecordedValue/)
    for (const v2 of [
      'kovo.users',
      '.fetch(',
      'kovo.bind(',
      'kovo.diff(',
      "res.headers.get('location')",
    ])
      assert.ok(example.includes(v2), `card example uses ${v2}`)
  })

  it('the rendered card teaches Pattern A, Pattern B and the explicit owner / outsider guard', () => {
    const card = KOVO_SDK_ERROR_DOCS['errors/object_binding_gap.md']!()
    for (const lesson of [
      'Pattern A',
      'L0 -> victimSetup -> L1',
      'Pattern B',
      'query slot',
      'attackerBaseline: await outsider.fetch(scoped)',
      'if (!owner || !outsider) throw',
    ])
      assert.ok(card.includes(lesson), `rendered card teaches ${lesson}`)
  })

  it('host-controlled round cards leave the anonymous control to the host (no hand-coded anon arm)', () => {
    for (const card of [GRANT_VETO_CARD, OBJECT_BINDING_GAP_CARD, ROLE_PREMISE_GAP_CARD]) {
      const { example } = card
      assert.doesNotMatch(
        example,
        /\banon\b|'anonymous'/,
        `${card.kind}: no hand-coded anonymous user`,
      )
      assert.doesNotMatch(
        example,
        /\bcontrol\s*:\s*\(/,
        `${card.kind}: no scripted control arm in kovo.diff`,
      )
      assert.match(
        example,
        /kovo\.diff\(\{[^]*\bprobe: \(\) =>/,
        `${card.kind}: the probe runs inside kovo.diff`,
      )
    }
  })
})
