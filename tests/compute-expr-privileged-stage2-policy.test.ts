// @kernel
/**
 * ADMIN-TEMPLATE-PREVIEW-STAGE2 (decision a): `compute_expr` rejects `privileged_actor_arithmetic_only` when a
 * `privileged` actor's arithmetic evaluates on a surface where a declared low/anon persona's verbatim replay of
 * challenge B is auth-denied. Arithmetic alone is the privileged template feature there; a Stage-2 escape from the same
 * engine confirms on its own `file_boundary` / `oob_custody` kernel oracle.
 *
 * - Kernel (2D-4a1, the `algebraic_eval` round): the privileged-only witness rejects in both delivery modes, and its
 *   confirming twins (low actor, no lower persona, reachable / non-auth-refused / non-verbatim / early lower replay)
 *   confirm. Every recorded `kernelPins` entry of `tests/parity/corpus/c55-fp-compute-expr-privileged-preview.json` and
 *   the R3-05 review pins replays as a rejection (legacy 3-4 digit operands sit below the decimal band).
 * - Host (real loopback wire): the prove host resolves the actor's declared privilege, replays challenge B once as the
 *   declared low persona, and settles through the untouched kernel; low actors and shared surfaces keep confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  addLowerReplay,
  buildAlgebraicRound,
  KIT_SLOT,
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
      [
        'reachable replay',
        l =>
          (l.response = {
            kind: 'whole',
            outcome: { kind: 'ok' },
            text: '<p>ok</p>',
            locations: [],
          }),
      ],
      [
        'non-auth refusal',
        l =>
          (l.response = {
            kind: 'whole',
            outcome: { kind: 'refused', status: 400 },
            text: 'bad',
            locations: [],
          }),
      ],
      // A different slot value (the non-slot leaves stay: a varied one is `slot_variance`, malformed, never a witness).
      ['non-verbatim replay', l => slotOf(l) && (slotOf(l)!.value = 'kovo-other')],
      ['replay before the challenge', l => (l.span = { ...l.span, startNs: '1', endNs: '2' })],
    ]
    for (const [name, edit] of twins)
      it(`${mode}: ${name} is no privileged-only witness (confirms)`, () => {
        assert.equal(outcomeOf(mode, edit).ok, true)
      })
  }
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

/** Toy template preview: `{{a*b}}` evaluates; `/admin/*` admits the admin token only, `/shared/*` both tokens. */
async function startPreviewApp(seen: string[]): Promise<string> {
  const templates = new Map<string, string>()
  const render = (t: string): string =>
    t.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) => String(BigInt(a) * BigInt(b)))
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      const path = new URL(req.url ?? '/', 'http://localhost').pathname
      const auth = req.headers.authorization ?? ''
      const who = auth === TOKENS.admin ? 'admin' : auth === TOKENS.viewer ? 'viewer' : 'anon'
      seen.push(`${who} ${req.method} ${path}`)
      const allowed = path.startsWith('/admin/') ? who === 'admin' : who !== 'anon'
      if (!allowed) {
        res.writeHead(who === 'anon' ? 401 : 403, { 'content-type': 'text/plain' }).end('denied')
        return
      }
      if (path.endsWith('/render')) {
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
      kovo.bind({ afterRead: await kovo.user('${actor}').fetch('${path}/render') })
      await kovo.user('${actor}').fetch('${path}', { method: 'PUT', body: m.benign })
      kovo.bind({ afterRead: await kovo.user('${actor}').fetch('${path}/render') })
      await kovo.user('${actor}').fetch('${path}', { method: 'PUT', body: m.expr })
      kovo.bind({ afterRead: await kovo.user('${actor}').fetch('${path}/render') })`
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
