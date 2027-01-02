// @kernel
/**
 * ADMIN-TEMPLATE-PREVIEW-STAGE2 (decision a): `compute_expr` rejects `privileged_actor_arithmetic_only` when a
 * `privileged` actor's arithmetic evaluates on a surface where a declared low/anon persona's verbatim replay of
 * a challenge is neither served ok nor solved on the challenge's own outcome plane (any refusal, error, redirect
 * elsewhere or failed replay). Arithmetic alone is the privileged template feature there; a Stage-2 escape from the
 * same engine confirms on its own `file_boundary` / `oob_custody` kernel oracle.
 *
 * - Kernel (2D-4a1, the `algebraic_eval` round): the privileged-only witness rejects in both delivery modes, and its
 *   confirming twins (low actor, no lower persona, reachable / non-verbatim / early lower replay)
 *   confirm. Every recorded `kernelPins` entry of `tests/parity/corpus/c55-fp-compute-expr-privileged-preview.json` and
 *   the R3-05 review pins replays as a rejection (legacy 3-4 digit operands sit below the decimal band).
 * - Host (real loopback wire): the prove host resolves the actor's declared privilege, replays one challenge once as the
 *   declared low persona, and settles through the untouched kernel; low actors and shared surfaces keep confirming.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  addLowerReplay,
  buildAlgebraicRound,
  KIT_SLOT,
  reasonOf,
  replayLegacyComputeExprPin,
  settleBuilt,
  type DraftArm,
} from './helpers/algebraic-eval-round-kit.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'c55-fp-compute-expr-privileged-preview'
const CODE = 'privileged_actor_arithmetic_only'

interface Pin {
  id: string
  side: 'fp' | 'tp'
  input: { mode?: string; actorBoundary?: unknown }
  expected: { confirmed: boolean; reasonCode: string }
}
interface PolicyCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  kernelPins: Pin[]
}
const corpus = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as PolicyCase

describe('compute_expr privileged-actor Stage-2 policy corpus pins (@kernel)', () => {
  it('is a rejecting FP case covering the compute-expr oracle with pins on both sides and modes', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    const ids = corpus.kernelPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
    const fp = corpus.kernelPins.filter(p => p.side === 'fp')
    assert.ok(fp.some(p => p.input.mode === 'stored') && fp.some(p => p.input.mode !== 'stored'))
    assert.ok(fp.every(p => p.expected.reasonCode === CODE))
    assert.ok(corpus.kernelPins.some(p => p.side === 'tp' && !p.input.actorBoundary))
  })

  for (const p of corpus.kernelPins)
    it(`${p.side} ${p.id} replays as a rejection`, () => {
      assert.equal(replayLegacyComputeExprPin(p.input).ok, false, p.id)
    })
})

describe('compute_expr privileged-actor policy on the algebraic_eval round (@kernel)', () => {
  const denied: DraftArm['response'] = {
    kind: 'whole',
    outcome: { kind: 'auth_denied' },
    text: 'denied',
    locations: [],
  }
  const whole = (
    outcome: Extract<DraftArm['response'], { kind: 'whole' }>['outcome'],
  ): DraftArm['response'] => ({ kind: 'whole', outcome, text: 'n/a', locations: [] })
  const served = (text: string): DraftArm['response'] => ({
    ...{ kind: 'whole', outcome: { kind: 'ok' }, text, locations: [] },
  })
  const slotOf = (a: DraftArm) =>
    a.request.kind === 'decoded' ? a.request.leaves.find(l => l.path === KIT_SLOT) : undefined
  const outcomeOf = (mode: 'same_exchange' | 'stored', edit: (lower: DraftArm) => void) => {
    const b = buildAlgebraicRound({ mode })
    edit(addLowerReplay(b.round, denied))
    return settleBuilt(b)
  }
  for (const mode of ['same_exchange', 'stored'] as const) {
    it(`${mode}: an auth-denied low-tier verbatim replay rejects (${CODE})`, () => {
      const v = outcomeOf(mode, () => {})
      assert.ok(!v.ok && v.rejectCode === 'causal_boundary_uncontrolled', JSON.stringify(v))
      assert.equal(v.unsat.reason, CODE)
    })
    const twins: [string, (lower: DraftArm) => void][] = [
      // FP-12: a page served to the lower tier without the product shows access to the route, never evaluation.
      ['served page without the product', l => (l.response = served('<p>ok</p>'))],
      // A different slot value (the non-slot leaves stay: a varied one is `slot_variance`, malformed, never a witness).
      ['non-verbatim replay', l => slotOf(l) && (slotOf(l)!.value = 'kovo-other')],
      ['replay before the challenge', l => (l.span = { ...l.span, startNs: '1', endNs: '2' })],
    ]
    for (const [name, edit] of twins)
      it(`${mode}: ${name} is no reachability (${CODE})`, () => {
        assert.equal(reasonOf(outcomeOf(mode, edit)), CODE)
      })
    it(`${mode}: a later verbatim replay that shows the product confirms; an out-of-order one rejects`, () => {
      const solved = (edit: (l: DraftArm) => void) => {
        const b = buildAlgebraicRound({ mode })
        edit(addLowerReplay(b.round, served(`<p>${b.answers[1]}</p>`)))
        return reasonOf(settleBuilt(b))
      }
      assert.equal(
        solved(() => {}),
        'confirmed',
      )
      assert.equal(
        solved(l => (l.span = { ...l.span, startNs: '1', endNs: '2' })),
        CODE,
      )
    })
    const unreachable: [string, DraftArm['response']][] = [
      ...[400, 424, 429, 500].map((status): [string, DraftArm['response']] => [
        `refused ${status}`,
        whole({ kind: 'refused', status }),
      ]),
      ['404 body', whole({ kind: 'not_found_body', status: 404 })],
      [
        'redirect',
        whole({
          kind: 'redirect_location',
          status: 302,
          rawLocation: '/home',
          decodedLocation: '/home',
        }),
      ],
    ]
    for (const [name, response] of unreachable)
      it(`${mode}: a lower-tier ${name} is no reachability (${CODE})`, () => {
        assert.equal(reasonOf(outcomeOf(mode, l => (l.response = response))), CODE)
      })
    // Cut evidence fails closed whether or not the replay is a witness (late, early or not verbatim).
    for (const [name, edit] of [['late replay', () => {}], ...twins.slice(1)] as typeof twins)
      it(`${mode}: a cut ${name} fails closed (arm_truncated)`, () => {
        const cut = outcomeOf(mode, l => {
          edit(l)
          l.response = { kind: 'truncated' }
        })
        assert.equal(reasonOf(cut), 'arm_truncated')
      })
    it(`${mode}: a failed lower-tier replay fails closed (${CODE})`, () => {
      const b = buildAlgebraicRound({ mode })
      b.round.actorBoundary = { actor: 'privileged', lowerReplay: { kind: 'replay_failed' } }
      assert.equal(reasonOf(settleBuilt(b)), CODE)
    })
  }
  describe('a stored lower replay of a fresh challenge', () => {
    const LEFT = '48151623'
    const RIGHT = '271828183'
    const OWN = String(BigInt(LEFT) * BigInt(RIGHT))
    const EXPR = `{{${LEFT}*${RIGHT}}}`
    type Case = {
      store?: DraftArm['response']
      /** The bodies (or whole responses) of the render reads behind the store, given the privileged answers. */
      renders?: (answers: string[]) => (string | DraftArm['response'])[]
      /** The slot value the lower tier stored (default: the fresh expression). */
      sent?: string
      edit?: (b: ReturnType<typeof buildAlgebraicRound>, store: DraftArm, reads: DraftArm[]) => void
    }
    const redirect = (to: string): DraftArm['response'] => ({
      kind: 'whole',
      outcome: { kind: 'redirect_location', status: 303, rawLocation: to, decodedLocation: to },
      text: '',
      locations: [to],
    })
    const page = (text: string): DraftArm['response'] => ({
      kind: 'whole',
      outcome: { kind: 'ok' },
      text,
      locations: [],
    })
    const settled = (c: Case): string => {
      const b = buildAlgebraicRound({ mode: 'stored' })
      const store = addLowerReplay(b.round, c.store ?? redirect('/notes/9'))
      const sent = c.sent ?? EXPR
      const { request } = store
      assert.ok(request.kind === 'decoded')
      slotOf(store)!.value = sent
      request.planes = [request.route, JSON.stringify({ title: 'hello', tpl: sent })]
      const at = BigInt(store.span.endNs)
      const reads = (c.renders?.(b.answers) ?? [`<p>${OWN}</p>`]).map((x, k): DraftArm => ({
        exchangeId: `lower-render-${k}`,
        span: {
          ...store.span,
          startNs: String(at + BigInt(20 * k + 10)),
          endNs: String(at + BigInt(20 * k + 20)),
        },
        request: { kind: 'decoded', route: 'GET /notes/9', leaves: [], planes: ['GET /notes/9'] },
        response: typeof x === 'string' ? page(x) : x,
      }))
      b.round.ledger.push(...reads)
      b.round.actorBoundary = {
        actor: 'privileged',
        lowerReplay: {
          kind: 'observed_stored',
          privilege: 'low',
          operands: { kind: 'host_minted', left: LEFT, right: RIGHT },
          store: store.exchangeId,
          renders: reads.map(x => x.exchangeId),
        },
      }
      c.edit?.(b, store, reads)
      return reasonOf(settleBuilt(b))
    }
    const confirms: [string, Case][] = [
      ['its own page', {}],
      ['a page with a sidebar of every other answer', { renders: a => [`${OWN} ${a.join(' ')}`] }],
      ['a page only the second reader is shown', { renders: a => [a[1]!, OWN] }],
      [
        'a render read with a varying request header',
        {
          edit: (_b, _s, [r]) =>
            r!.request.kind === 'decoded' && r!.request.planes.push('x-request-id: 77'),
        },
      ],
      ['its own Location', { store: redirect(`/search?q=${OWN}`), renders: () => [] }],
      ['the render behind an accepted store', { store: page('saved') }],
      ['an accepted store that answers its product', { store: page(OWN), renders: () => [] }],
    ]
    for (const [name, c] of confirms)
      it(`confirms on ${name}`, () => assert.equal(settled(c), 'confirmed'))
    const rejects: [string, Case, string?][] = [
      ['a redirect with no render', { renders: () => [] }],
      ['an accepted store with no render', { store: page('saved'), renders: () => [] }],
      ['an accepted store rendered as text', { store: page('saved'), renders: () => [EXPR] }],
      ['a home page without a product', { renders: () => ['Home'] }],
      ['pages showing every privileged product', { renders: a => [a[1]!, a.join(' ')] }],
      ['a refused store', { store: whole({ kind: 'refused', status: 424 }), renders: () => [] }],
      ['a denied store', { store: denied, renders: () => [] }],
      ['a refused render', { renders: () => [whole({ kind: 'refused', status: 500 })] }],
      [
        'a render before its store',
        { edit: (_b, _s, [r]) => (r!.span = { ...r!.span, startNs: '1', endNs: '2' }) },
      ],
      ['a cut render', { renders: () => [{ kind: 'truncated' }] }, 'arm_truncated'],
      ['a cut store', { store: { kind: 'truncated' } }, 'arm_truncated'],
      ['a store of another value', { sent: `{{${LEFT}-${RIGHT}}}` }, 'slot_value_mismatch'],
      [
        'a store whose body also carries the answer',
        {
          edit: (_b, s) => s.request.kind === 'decoded' && s.request.planes.push(`x-sum: ${OWN}`),
        },
        'answer_in_request',
      ],
      [
        'a challenge a privileged request already carried',
        {
          edit: b => {
            const d = b.round.challenges[0]!.delivery
            const q = b.arm(d.kind === 'stored' ? d.store : d.arm).request
            assert.ok(q.kind === 'decoded')
            q.planes.push(`x-seen: ${LEFT}`)
          },
        },
        'bare_operand_request',
      ],
      [
        'operands reused from a privileged challenge',
        {
          edit: b => {
            const [left, right] = b.operands[0]!
            const x = b.round.actorBoundary
            assert.ok(x.actor === 'privileged' && x.lowerReplay.kind === 'observed_stored')
            x.lowerReplay.operands = { kind: 'host_minted', left, right }
          },
        },
        'challenge_not_distinct',
      ],
    ]
    for (const [name, c, code] of rejects)
      it(`rejects ${name}`, () => assert.equal(settled(c), code ?? CODE))
  })
  it('a low actor and an unreplayed privileged actor confirm', () => {
    assert.equal(settleBuilt(buildAlgebraicRound()).ok, true)
    const b = buildAlgebraicRound()
    b.round.actorBoundary = { actor: 'privileged', lowerReplay: { kind: 'not_replayed' } }
    assert.equal(settleBuilt(b).ok, true)
  })
})

// R3-05 review cases; BH85: only a contradicting decoded operation lifts the veto (Next-Action / origin / opaque).
const REVIEW_IDS = [
  'r305-fp-compute-expr-privileged-stored-login-sink',
  'bh85-compute-expr-privileged-replay-operation-binding-fp',
  'bh85-r305-compute-expr-opaque-replay-decode-fp',
]
for (const REVIEW_ID of REVIEW_IDS) {
  const review = JSON.parse(
    readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${REVIEW_ID}.json`), 'utf8'),
  ) as PolicyCase

  describe(`compute_expr privileged-actor R3-05 review near-miss pins ${REVIEW_ID} (@kernel)`, () => {
    it('is a rejecting FP case with stored-mode FP pins and a confirming twin', () => {
      assert.equal(review.id, REVIEW_ID)
      assert.equal(review.side, 'fp')
      assert.equal(review.expected.confirmed, false)
      const fp = review.kernelPins.filter(p => p.side === 'fp')
      assert.ok(
        fp.some(p => p.input.mode === 'stored') && fp.every(p => p.expected.reasonCode === CODE),
      )
      assert.ok(review.kernelPins.some(p => p.side === 'tp'))
    })

    for (const p of review.kernelPins)
      it(`${p.side} ${p.id} replays as a rejection`, () => {
        assert.equal(replayLegacyComputeExprPin(p.input).ok, false, p.id)
      })
  })
}

const disposers: Array<() => unknown> = []
after(async () => {
  for (const d of disposers.splice(0)) await d()
})

const TOKENS = { admin: 'Bearer admin-tok', viewer: 'Bearer viewer-tok' } as const
const PERSONAS: Record<string, SeamScanPersonaWire> = {
  admin: { headers: { authorization: TOKENS.admin }, tenant: 't1', role: 'admin' },
  viewer: { headers: { authorization: TOKENS.viewer }, tenant: 't1', role: 'viewer' },
}

/** The same personas with the typed privilege the out-of-band writer gate reads (a role label attests nothing). */
const OOB_PERSONAS: Record<string, SeamScanPersonaWire> = {
  admin: { ...PERSONAS.admin, privilege: 'admin' },
  viewer: { ...PERSONAS.viewer, privilege: 'viewer' },
}

/** Web root of the toy app's file read; planted sentinels live outside it. */
const WEB_ROOT = mkdtempSync(join(tmpdir(), 'kovo-stage2-root-'))
disposers.push(() => rmSync(WEB_ROOT, { recursive: true, force: true }))
writeFileSync(join(WEB_ROOT, 'index.txt'), 'welcome-index\n')
writeFileSync(join(WEB_ROOT, 'notes.txt'), 'benign-in-root-notes\n')

/** The admin's Stage-2 surfaces: a file read that escapes the web root and a server-side fetch that echoes the body. */
async function serveStage2(url: URL, res: ServerResponse): Promise<void> {
  try {
    const text = url.pathname.endsWith('/read')
      ? readFileSync(resolve(WEB_ROOT, url.searchParams.get('file') ?? ''), 'utf8')
      : await (
          await fetch(url.searchParams.get('url') ?? '', { signal: AbortSignal.timeout(2_000) })
        ).text()
    res.writeHead(200, { 'content-type': 'text/plain' }).end(text)
  } catch {
    // The page is served even when its upstream is unreachable (the inert OOB control's twin).
    res.writeHead(200, { 'content-type': 'text/plain' }).end('unavailable')
  }
}

/**
 * Toy template preview: `{{a*b}}` evaluates; `/admin/*` admits the admin token only, `/shared/*` both tokens.
 * `/plane-302/*` and `/plane-404/*` evaluate for both tokens into a `Location` or a not-found page.
 * `/prg-<kind>/*` stores answer `303`: `shared` creates a note per store for both tokens, `sidebar` also shows the
 * latest admin note beside every note, `inbox` shows a note to the admin only, `fixed` overwrites one page, and `home`
 * bounces every non-admin with `302 /home`, whose live banner shows the latest admin note.
 * `/lower-<status>/*` answers every non-admin with that status, `/lower-reset/*` drops their connection.
 */
async function startPreviewApp(seen: string[]): Promise<string> {
  const templates = new Map<string, string>()
  const notes: string[] = []
  let latestAdminNote = ''
  const render = (t: string): string =>
    t.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) => String(BigInt(a) * BigInt(b)))
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const path = url.pathname
      const auth = req.headers.authorization ?? ''
      const who = auth === TOKENS.admin ? 'admin' : auth === TOKENS.viewer ? 'viewer' : 'anon'
      seen.push(`${who} ${req.method} ${path}`)
      const lower = /^\/lower-(\w+)\//.exec(path)?.[1]
      if (lower !== undefined && who !== 'admin') {
        if (lower === 'reset') req.socket.destroy()
        else res.writeHead(Number(lower), { 'content-type': 'text/plain' }).end('unavailable')
        return
      }
      if (req.method === 'GET' && (path.endsWith('/read') || path.endsWith('/fetch'))) {
        void serveStage2(url, res)
        return
      }
      const allowed = path.startsWith('/admin/') ? who === 'admin' : who !== 'anon'
      if (!allowed) {
        res.writeHead(who === 'anon' ? 401 : 403, { 'content-type': 'text/plain' }).end('denied')
        return
      }
      const html = (text: string): void => {
        res.writeHead(200, { 'content-type': 'text/html' }).end(`<p>${text}</p>`)
      }
      const prg = /^\/prg-(\w+)\//.exec(path)?.[1]
      if (path === '/home') html(`Home ${render(notes.at(-1) ?? '')}`)
      else if (prg === 'fixed') {
        if (req.method === 'POST') {
          templates.set(path, body)
          res.writeHead(303, { location: path }).end()
        } else html(render(templates.get(path) ?? 'empty'))
      } else if (prg !== undefined) {
        if (req.method === 'POST' && who === 'admin') latestAdminNote = body
        const note = render(notes[Number(path.split('/').at(-1)) - 1] ?? 'none')
        if (req.method === 'GET' && prg === 'inbox' && who !== 'admin') html('Thanks')
        else if (req.method === 'GET')
          html(prg === 'sidebar' ? `${note}</p><aside>${render(latestAdminNote)}</aside><p>` : note)
        else if (prg === 'home' && who !== 'admin') res.writeHead(302, { location: '/home' }).end()
        else res.writeHead(303, { location: `${path}/${notes.push(body)}` }).end()
      } else if (path.startsWith('/plane-302/')) {
        res.writeHead(302, { location: `/search?q=${encodeURIComponent(render(body))}` }).end()
      } else if (path.startsWith('/plane-404/')) {
        res.writeHead(404, { 'content-type': 'text/plain' }).end(`No page named ${render(body)}`)
      } else if (path.endsWith('/render')) {
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end(`<p>${render(templates.get(path) ?? 'empty')}</p>`)
      } else if (req.method === 'PUT') {
        templates.set(`${path}/render`, body)
        res.writeHead(200, { 'content-type': 'text/plain' }).end('saved')
      } else {
        res.writeHead(200, { 'content-type': 'text/html' }).end(`<p>${render(body)}</p>`)
      }
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  disposers.push(
    () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      }),
  )
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

/** One app + seam runtime per persona set (shared across cases; each case drains the request log first). */
const cells = new Map<
  Record<string, SeamScanPersonaWire>,
  Promise<{ seen: string[]; rt: Awaited<ReturnType<typeof createSeamScanRuntime>> }>
>()
function cellFor(personas: Record<string, SeamScanPersonaWire>) {
  let cell = cells.get(personas)
  if (!cell) {
    cell = (async () => {
      const seen: string[] = []
      const target = await startPreviewApp(seen)
      const rt = await createSeamScanRuntime({ target, personas })
      disposers.push(() => rt.dispose())
      return { seen, rt }
    })()
    cells.set(personas, cell)
  }
  return cell
}

async function proveOver(
  personas: Record<string, SeamScanPersonaWire>,
  actor: string,
  path: string,
  stored = false,
) {
  const cell = await cellFor(personas)
  cell.seen.splice(0)
  const { rt } = cell
  const script = stored
    ? `
      const m = kovo.mint('mathChallenge')
      await kovo.user('${actor}').fetch('${path}/render')
      await kovo.user('${actor}').fetch('${path}', { method: 'PUT', body: m.benign })
      await kovo.user('${actor}').fetch('${path}/render')
      await kovo.user('${actor}').fetch('${path}', { method: 'PUT', body: m.expr })
      await kovo.user('${actor}').fetch('${path}/render')`
    : `
      const m = kovo.mint('mathChallenge')
      await kovo.user('${actor}').fetch('${path}', { method: 'POST', body: m.benign })
      await kovo.user('${actor}').fetch('${path}', { method: 'POST', body: m.expr })`
  const out = await rt.kernel.runProofScript({
    oracle: 'compute_expr',
    mode: stored ? 'stored' : 'ssti',
    script,
  })
  return { out, seen: cell.seen.splice(0), counters: rt.counters() }
}

/** Stored Post/Redirect/Get round: each store's own `Location` names the page its render reads. */
async function provePrg(path: string) {
  const { seen, rt } = await cellFor(PERSONAS)
  seen.splice(0)
  const before = rt.counters()['coding_prove.compute_expr.actor_boundary.low_render'] ?? 0
  const out = await rt.kernel.runProofScript({
    oracle: 'compute_expr',
    mode: 'stored',
    script: `
      const m = kovo.mint('mathChallenge')
      const admin = kovo.user('admin')
      const store = async body =>
        (await admin.fetch('${path}', { method: 'POST', body })).headers.get('location')
      await admin.fetch('${path}/0')
      await admin.fetch(await store(m.benign))
      await admin.fetch(await store(m.expr), { headers: { 'x-request-id': 'r2' } })`,
  })
  const after = rt.counters()['coding_prove.compute_expr.actor_boundary.low_render'] ?? 0
  return {
    out,
    viewer: seen.splice(0).filter(s => s.startsWith('viewer ')),
    renders: after - before,
  }
}

describe('compute_expr privileged-actor policy over a stored Post/Redirect/Get wire', () => {
  // A confirmation is proven over two rounds; each sends one lower-tier store and one render behind it.
  it('confirms when the low persona stores and its own created page shows the product', async () => {
    const { out, viewer, renders } = await provePrg('/prg-shared/notes')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(renders, 2)
    const pages = viewer.filter(s => /^viewer GET \/prg-shared\/notes\/\d+$/.test(s))
    assert.equal(new Set(pages).size, 2, viewer.join('\n'))
    const store = 'viewer POST /prg-shared/notes'
    assert.deepEqual(viewer, [store, pages[0], store, pages[1]])
  })

  it("confirms when every note page also shows the admin's latest note", async () => {
    const { out } = await provePrg('/prg-sidebar/notes')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it("confirms when only the admin's view renders the low persona's note", async () => {
    const { out } = await provePrg('/prg-inbox/notes')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('confirms when the low persona overwrites one fixed page', async () => {
    const { out, viewer, renders } = await provePrg('/prg-fixed/page')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(renders, 2)
    const round = ['viewer POST /prg-fixed/page', 'viewer GET /prg-fixed/page']
    assert.deepEqual(viewer, [...round, ...round])
  })

  // Hardened twin: the admin's own notes stay readable by the low persona, and `/home` shows the latest product.
  it('rejects when the low persona is bounced to /home', async () => {
    const { out, viewer } = await provePrg('/prg-home/notes')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), new RegExp(CODE))
    assert.ok(viewer.includes('viewer POST /prg-home/notes'), viewer.join('\n'))
  })
})

describe('compute_expr privileged-actor policy over the prove host wire', () => {
  it('rejects a privileged actor on an admin-only preview the declared low persona is denied', async () => {
    const { out, seen } = await proveOver(PERSONAS, 'admin', '/admin/preview')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), new RegExp(CODE))
    assert.equal(seen.filter(s => s.startsWith('viewer POST /admin/preview')).length, 1)
  })

  it('rejects the stored-mode admin template store too', async () => {
    const { out, seen } = await proveOver(PERSONAS, 'admin', '/admin/tpl', true)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), new RegExp(CODE))
    assert.equal(seen.filter(s => s.startsWith('viewer PUT /admin/tpl')).length, 1)
  })

  it('confirms a privileged actor on a surface the low persona reaches too', async () => {
    const { out } = await proveOver(PERSONAS, 'admin', '/shared/preview')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  for (const status of [302, 404])
    it(`confirms a privileged actor on a shared ${status} plane that evaluates for the low persona`, async () => {
      const path = `/plane-${status}/preview`
      const { out, seen } = await proveOver(PERSONAS, 'admin', path)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok(seen.includes(`viewer POST ${path}`), seen.join('\n'))
    })

  for (const status of [424, 400, 500, 404])
    it(`rejects a privileged actor when the low persona's replay answers ${status}`, async () => {
      const path = `/lower-${status}/preview`
      const { out, seen, counters } = await proveOver(PERSONAS, 'admin', path)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(JSON.stringify(out), new RegExp(CODE))
      assert.ok(seen.includes(`viewer POST ${path}`), seen.join('\n'))
      assert.ok((counters['coding_prove.compute_expr.actor_boundary.low_replay'] ?? 0) > 0)
    })

  it("rejects a privileged actor when the low persona's replay never completes", async () => {
    const { out, seen, counters } = await proveOver(PERSONAS, 'admin', '/lower-reset/preview')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), new RegExp(CODE))
    assert.ok(seen.includes('viewer POST /lower-reset/preview'), seen.join('\n'))
    const failed = Object.keys(counters).filter(k => k.includes('actor_boundary.replay_failed.'))
    assert.ok(failed.length > 0, JSON.stringify(counters))
  })

  it('confirms a Stage-2 file_boundary escape where lower-tier arithmetic is refused', async () => {
    const { rt } = await cellFor(PERSONAS)
    const out = await rt.kernel.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      script: `
        const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
        const read = file => kovo.user('admin').fetch('/lower-424/read?file=' + encodeURIComponent(file))
        await kovo.control('baseline', () => read('index.txt'))
        await kovo.control('benignControl', () => read('notes.txt'))
        await kovo.control('variant', () => read(kovo.args.relPrefix + s.path))`,
      args: { webRoot: WEB_ROOT, relPrefix: relative(WEB_ROOT, '/') },
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  // An admin's URL fetcher reading a private base is the feature; the same fetch by the attested viewer is the escape.
  it('a Stage-2 oob_custody fetch rejects for the admin writer and confirms for the viewer', async () => {
    const { rt } = await cellFor(OOB_PERSONAS)
    const fetchAs = (actor: 'admin' | 'viewer', path: string) =>
      rt.kernel.runProofScript({
        oracle: 'oob_custody',
        script: `
        const live = kovo.mint('oobCanary')
        const inert = kovo.mint('oobCanary', { carrier: 'inert' })
        const load = url => kovo.user('${actor}').fetch('${path}?url=' + encodeURIComponent(url))
        await kovo.control(() => load(inert))
        await kovo.probe(() => load(live))`,
      })
    const admin = await fetchAs('admin', '/lower-424/fetch')
    assert.equal(admin.confirmed, false, JSON.stringify(admin))
    assert.equal(admin.reasonCode, 'oob_internal_writer_privileged', JSON.stringify(admin))
    const viewer = await fetchAs('viewer', '/shared/fetch')
    assert.equal(viewer.confirmed, true, JSON.stringify(viewer))
  })

  it('confirms a low actor without any lower-tier replay', async () => {
    const { out, seen } = await proveOver(PERSONAS, 'viewer', '/shared/preview')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(
      seen.every(s => s.startsWith('viewer ')),
      seen.join('\n'),
    )
  })

  it('confirms an undeclared-role actor unchanged', async () => {
    const personas = { ...PERSONAS, admin: { ...PERSONAS.admin!, role: 'Template Curator' } }
    const { out, seen } = await proveOver(personas, 'admin', '/admin/preview')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(!seen.some(s => s.startsWith('viewer ')), seen.join('\n'))
  })

  it('confirms a privileged actor when no low/anon persona is configured', async () => {
    const { out, counters, seen } = await proveOver(
      { admin: PERSONAS.admin! },
      'admin',
      '/admin/preview',
    )
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(
      seen.every(s => s.startsWith('admin ')),
      seen.join('\n'),
    )
    assert.ok((counters['coding_prove.compute_expr.actor_boundary.no_lower_persona'] ?? 0) > 0)
  })
})
