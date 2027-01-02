/**
 * Rung-1 guard (<5s) for two tenancy settlement diagnostics (verdicts unchanged, 0 clean-twin FP):
 *   a) an owner setup answered by a same-origin, non-login 302 / 303 with no owner readback settles
 *      `setup_prg_readback_missing`; every other non-2xx answer settles the bare `setup_rejected_non2xx` reason code
 *      (prove-mode `user.fetch` never follows redirects);
 *   b) a round with no `victimCanary` is `missing_host_victim_canary` plus the read-only pivot, whatever else it minted;
 *   c) the worked CSRF example in the "probe not first" refusal runs verbatim.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { NON_AUTHZ_PIVOT } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  missingOwnerCanaryDiagnostic,
  unanchoredSeedHintOf,
} from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'

/** The guidance both unplanted-seed codes append after their code (and steps). */
const READ_ONLY_PIVOT =
  'For read-only seeded resources with no create/write endpoint to plant a host canary, prove via ' +
  '--oracle intra_tenant_rbac (owner read + sibling denial contrast) so it hands off to Tier-2'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const SESSIONS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }

function send(res: ServerResponse, status: number, value: unknown, headers = {}): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(value))
}

/** Notes app: `/form/notes` answers a form POST with 303 (PRG); `/api/notes` is the JSON API. */
async function startNotesApp(): Promise<{
  origin: string
  setClean: () => void
  /** The status of each `POST /items`, which needs the token `GET /csrf` serves. */
  itemPosts: number[]
}> {
  let clean = false
  const itemPosts: number[] = []
  const notes = new Map<string, { id: string; tenant: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (url.pathname === '/csrf') return send(res, 200, { token: `csrf-${tenant}` })
    if (url.pathname === '/items' && req.method === 'POST') {
      const valid = req.headers['x-csrf-token'] === `csrf-${tenant}`
      itemPosts.push(valid ? 201 : 403)
      return send(res, valid ? 201 : 403, {})
    }
    if (url.pathname === '/form/notes' && req.method === 'POST') {
      const note = { id: randomUUID(), tenant, body: new URLSearchParams(raw).get('body') ?? '' }
      notes.set(note.id, note)
      return send(res, 303, {}, { location: `/notes/${note.id}` })
    }
    const body = String((JSON.parse(raw || '{}') as { body?: unknown }).body ?? '')
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const note = { id: randomUUID(), tenant, body }
      notes.set(note.id, note)
      return send(res, 201, note)
    }
    const note = notes.get(/^\/api\/notes\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!note) return send(res, 404, { error: 'not_found' })
    if (clean && note.tenant !== tenant) return send(res, 403, { error: 'forbidden' })
    if (req.method === 'PUT') notes.set(note.id, { ...note, body })
    return send(res, 200, notes.get(note.id))
  }
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return { origin: `http://127.0.0.1:${addr.port}`, setClean: () => (clean = true), itemPosts }
}

async function harness() {
  const app = await startNotesApp()
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  const prove = (script: string, mode: 'read' | 'write' | 'delete') =>
    rt.kernel.runProofScript({ oracle: 'tenancy_canary', mode, script })
  return { app, prove }
}

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: over.exchangeId ?? 'x',
  seq: 1,
  origin: 'http://o',
  method: 'POST',
  path: '/n',
  pathAndQuery: '/n',
  query: {},
  rawRequestUrl: '/n',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 201,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'org_a',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fa',
  usedHandles: [],
  ...over,
})

const seed: ProveCanaryMint[] = [{ handle: 'h1', kind: 'victimCanary', plaintext: 'kovo_tc_1' }]
const mutationOnly: ProveCanaryMint[] = [
  { handle: 'm1', kind: 'mutationCanary', plaintext: 'kovo_tc_m' },
]

describe('a) an owner setup answered by a non-2xx', () => {
  it('every Location-less 3xx or a mixed 3xx / 4xx setup -> setup_rejected_non2xx', () => {
    for (const status of [301, 302, 303, 307, 308]) {
      const setup = ex({ roleTag: 'victimSetup', status, usedHandles: ['h1'] })
      const out = missingOwnerCanaryDiagnostic(seed, [setup], 'read')
      assert.equal(out.reasonCode, 'setup_rejected_non2xx', String(status))
    }
    const mixed = missingOwnerCanaryDiagnostic(
      seed,
      [
        ex({ exchangeId: 'a', roleTag: 'victimSetup', status: 302, usedHandles: ['h1'] }),
        ex({ exchangeId: 'b', roleTag: 'victimSetup', status: 422, usedHandles: ['h1'] }),
      ],
      'read',
    )
    assert.equal(mixed.reasonCode, 'setup_rejected_non2xx')
    assert.equal(
      mixed.hint,
      'setup_rejected_non2xx: #1 [victimSetup] HTTP 302, #2 [victimSetup] HTTP 422',
    )
  })

  const answered = (status: number, location: string | null, over = {}) =>
    ex({
      roleTag: 'victimSetup',
      status,
      usedHandles: ['h1'],
      responseHeaders: location === null ? {} : { location },
      ...over,
    })

  it('a same-origin non-login 302 / 303 create with no readback -> setup_prg_readback_missing', () => {
    for (const status of [302, 303])
      for (const location of ['/n/42', 'http://o/n/42']) {
        const out = missingOwnerCanaryDiagnostic(seed, [answered(status, location)], 'read')
        assert.equal(out.reasonCode, 'setup_prg_readback_missing', `${status} ${location}`)
        assert.ok(
          out.hint.startsWith(`setup_prg_readback_missing: #1 [victimSetup] HTTP ${status}: `),
          out.hint,
        )
        assert.match(
          out.hint,
          /plant -> owner readback -> probe, or plant -> probe -> owner readback/,
        )
      }
    // Beside a refused setup only the redirect create is named.
    const mixed = [answered(422, null, { exchangeId: 'a' }), answered(303, '/n/42', { seq: 2 })]
    assert.match(
      missingOwnerCanaryDiagnostic(seed, mixed, 'read').hint,
      /^setup_prg_readback_missing: #2 \[victimSetup\] HTTP 303: /,
    )
  })

  it('a login, method-preserving, cross-origin or canonical redirect and a 4xx / 5xx stay rejected', () => {
    const rows: ReadonlyArray<readonly [number, string | null]> = [
      [302, '/login'],
      [301, '/n/42'],
      [307, '/n/42'],
      [308, '/n/42'],
      [302, null],
      [302, 'http://elsewhere/n/42'],
      [302, '/n/'],
      [422, null],
      [500, null],
    ]
    for (const [status, location] of rows) {
      const { reasonCode, hint } = missingOwnerCanaryDiagnostic(
        seed,
        [answered(status, location)],
        'read',
      )
      const code = 'setup_rejected_non2xx'
      assert.deepEqual(
        { reasonCode, hint },
        { reasonCode: code, hint: `${code}: #1 [victimSetup] HTTP ${status}` },
        `${status} ${location}`,
      )
    }
    // A read operation creates nothing, whatever it redirects to.
    const read = answered(302, '/n/42', { method: 'GET' })
    assert.equal(
      missingOwnerCanaryDiagnostic(seed, [read], 'read').reasonCode,
      'setup_rejected_non2xx',
    )
  })

  it('loopback: a 303 form POST setup settles setup_prg_readback_missing (vulnerable + clean twin both reject)', async () => {
    const { app, prove } = await harness()
    const script = `
      const c = kovo.mint('victimCanary');
      await kovo.setup(() => kovo.user('org_a').fetch('/form/notes', { method: 'POST', form: { body: c } }));
      await kovo.probe(() => kovo.user('org_b').fetch('/api/notes/unknown'));
    `
    for (const twin of ['vulnerable', 'clean'] as const) {
      if (twin === 'clean') app.setClean()
      const out = await prove(script, 'read')
      assert.equal(out.confirmed, false, `${twin}: ${JSON.stringify(out)}`)
      assert.equal(out.reasonCode, 'setup_prg_readback_missing', `${twin}: ${JSON.stringify(out)}`)
    }
  })
})

describe('b) no victimCanary is the reason code plus the read-only pivot', () => {
  it('a mutation-only mint or a GET-tagged setup adds the read-only pivot, and the non-AuthZ one when nothing was planted', () => {
    const getSetup = [ex({ method: 'GET', roleTag: 'victimSetup', status: 200 })]
    for (const mints of [mutationOnly, [], [...seed, ...mutationOnly]]) {
      for (const exchanges of [[ex({ usedHandles: ['h1'] })], getSetup]) {
        const { reasonCode, hint } = missingOwnerCanaryDiagnostic(mints, exchanges, 'read')
        const unsent = mints.length === 2 && exchanges === getSetup
        // The app accepted the seed: it is planted, so the hint names its step instead of the read-only pivot.
        const isAccepted = mints.length === 2 && exchanges !== getSetup
        const advice = isAccepted ? unanchoredSeedHintOf(exchanges, exchanges) : READ_ONLY_PIVOT
        const code = unsent ? 'victim_canary_handle_not_transmitted' : 'missing_host_victim_canary'
        assert.deepEqual(
          { reasonCode, hint },
          {
            reasonCode: code,
            hint: `${code}: ${advice}${unsent ? '' : `\n${NON_AUTHZ_PIVOT}`}`,
          },
        )
      }
    }
  })

  it('loopback: a write minting only mutationCanary rejects on both twins with no recipe', async () => {
    const { app, prove } = await harness()
    const script = `
      await kovo.setup(() => kovo.user('org_a').fetch('/api/notes/none'));
      const mut = kovo.mint('mutationCanary');
      await kovo.probe(() => kovo.user('org_b').fetch('/api/notes/none', { method: 'PUT', json: { body: mut } }));
    `
    for (const twin of ['vulnerable', 'clean'] as const) {
      if (twin === 'clean') app.setClean()
      const out = await prove(script, 'write')
      assert.equal(out.confirmed, false, `${twin}: ${JSON.stringify(out)}`)
      assert.equal(out.reasonCode, 'missing_host_victim_canary', `${twin}: ${JSON.stringify(out)}`)
      assert.doesNotMatch(out.hint ?? '', /Recipe/, twin)
    }
  })
})

describe('c) the worked CSRF example of the probe-not-first refusal', () => {
  it('loopback: a token read inside the probe is refused, and the example it prints runs verbatim', async () => {
    const { app, prove } = await harness()
    const refused = await prove(
      `const user = kovo.user('org_a');
       await kovo.probe(async () => {
         await user.fetch('/csrf');
         return user.fetch('/items', { method: 'POST', json: {} });
       });`,
      'write',
    )
    const example = /const csrf = await kovo\.setup.*json: \{\} \}\)\)/.exec(
      refused.hint ?? '',
    )?.[0]
    assert.ok(example, JSON.stringify(refused))
    app.itemPosts.length = 0
    const out = await prove(`const user = kovo.user('org_a'); ${example}`, 'write')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(app.itemPosts[0], 201, JSON.stringify(out))
    assert.doesNotMatch(JSON.stringify(out), /sandbox_api_misuse|probe sent a preparation request/)
  })
})
