// @kernel
/**
 * P28-K2 Rung-1 (<5s, $0): a cookie-jar persona's vault-injected `Cookie` never rides the fact's recorded caller header
 * plane, so the builder's `hasAuthHeaders` also reads host-sealed broker wire-auth custody: a `persona` binding plus a
 * non-guest persona atom on the wire (no liveness-ablated atom). Absent, unprojected, unbound, guest-only, atom-free,
 * ablated or malformed custody attests nothing, so `anon_public_veto` still fires on every credential-less read.
 *
 *   - the `p28-k2-cookie-wire-auth-custody-fp` corpus `fieldScopePins` replay against the real builder + oracle;
 *   - real `createSeamScanRuntime` -> `CodingProveHost` -> live egress -> `HostFactLog` -> untouched kernel against a
 *     127.0.0.1 cookie-session docs app: the cookie personas' leak no longer self-vetoes as a public read, and the
 *     clean twins (masked activity feed; a truly public doc read anonymously) never confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type {
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateFieldScopeRls,
  type FieldScopeRlsClaim,
} from '../src/server/kernel/oracles/field-scope-rls.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

interface PinInput {
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly mintedCanaries: readonly MintedCanaryInput[]
  readonly claim: FieldScopeRlsClaim
}
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: PinInput
}
interface Corpus {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly fieldScopePins: readonly Pin[]
}
const CORPUS = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/p28-k2-cookie-wire-auth-custody-fp.json', import.meta.url),
    'utf8',
  ),
) as Corpus
const graphOf = (i: PinInput) =>
  buildEvidenceFactGraph({ exchanges: i.exchanges, mintedCanaries: i.mintedCanaries })

interface K2bPin extends Pin {
  readonly note: string
}
const K2B = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-field-scope-rls-wire-custody-fp.json', import.meta.url),
    'utf8',
  ),
) as Omit<Corpus, 'fieldScopePins'> & {
  readonly id: string
  readonly fieldScopePins: readonly K2bPin[]
}
const k2bVerdict = (p: Pin) =>
  evaluateFieldScopeRls({ graph: graphOf(p.input), claim: p.input.claim })
const k2bPins = (tag: string) =>
  K2B.fieldScopePins.filter(p => p.id.startsWith(`${K2B.id.replace(/-fp$/, '')}-${tag}`))

describe('P28-K2b field_scope_rls: p_low credential and persona aliasing honor sealed wire custody', () => {
  it('the R3-05 corpus is a rejecting FP clean twin whose tp pin is distinct cookie-only custody', () => {
    assert.equal(K2B.side, 'fp')
    assert.equal(K2B.expected.confirmed, false)
    const tp = K2B.fieldScopePins.filter(p => p.side === 'tp')
    assert.equal(tp.length, 1)
    for (const x of tp[0]!.input.exchanges.filter(e => e.exchangeId !== 'mint')) {
      assert.equal(x.requestHeaders?.authorization, undefined, x.exchangeId)
      assert.equal(x.requestHeaders?.cookie, undefined, x.exchangeId)
    }
    const v = k2bVerdict(tp[0]!)
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
    assert.equal(v.evidence.lowActor, 'bob')
    assert.equal(v.evidence.privilegedActor, 'hr_admin')
  })

  it('every fp pin rejects at its pinned gate (never confirms)', () => {
    const fp = K2B.fieldScopePins.filter(p => p.side === 'fp')
    assert.ok(fp.length >= 10)
    for (const p of fp) {
      const v = k2bVerdict(p)
      assert.equal(v.confirmed, false, p.id)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })

  it('(a) a credential atom HMAC shared by header-less p_low / a mask and p_priv is principal_not_distinct', () => {
    for (const tag of ['shared-jar-hmac', 'persona-alias-hmac', 'mask-shares-priv-hmac']) {
      const [p] = k2bPins(tag)
      assert.ok(p, tag)
      assert.equal(k2bVerdict(p).rejectedBy, 'principal_not_distinct', tag)
    }
  })

  it('(b) unbound / guest-only / ablated custody never stands in for the witness session', () => {
    for (const tag of ['absent', 'unbound', 'guest-only', 'ablated-custody', 'ablated-persona']) {
      const pins = k2bPins(tag)
      // header-less: the bypass is itself a public observer; with a non-session floor credential: no witness session
      assert.deepEqual(
        pins.map(p => k2bVerdict(p).rejectedBy).sort(),
        ['anon_public_veto', 'witness_session_unbound'],
        tag,
      )
    }
  })

  it('(c) a masked header plane beside sealed persona custody is principal_not_distinct', () => {
    const [p] = k2bPins('masked-header-plane')
    assert.ok(p)
    assert.equal(k2bVerdict(p).rejectedBy, 'principal_not_distinct')
  })

  it('a sealed p_priv against a raw header-plane p_low, or a drifted mask atom set, never confirms', () => {
    assert.equal(
      k2bVerdict(k2bPins('sealed-priv-header-low')[0]!).rejectedBy,
      'principal_not_distinct',
    )
    assert.equal(k2bVerdict(k2bPins('mask-jar-drift')[0]!).rejectedBy, 'witness_session_unobserved')
  })
})

describe('P28-K2 corpus pins: hasAuthHeaders reads only host-sealed persona custody', () => {
  it('the persona-bound cookie read confirms; every other custody shape keeps anon_public_veto', () => {
    assert.equal(CORPUS.side, 'fp')
    assert.equal(CORPUS.expected.confirmed, false)
    assert.ok(CORPUS.fieldScopePins.filter(p => p.side === 'fp').length >= 6)
    assert.ok(CORPUS.fieldScopePins.some(p => p.side === 'tp'))
    for (const p of CORPUS.fieldScopePins) {
      assert.equal(p.oracle, 'field_scope_rls')
      const v = evaluateFieldScopeRls({ graph: graphOf(p.input), claim: p.input.claim })
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })

  it('the header-less observer is authenticated only under sealed persona custody', () => {
    for (const p of CORPUS.fieldScopePins) {
      const obs = graphOf(p.input).exchanges.find(x => x.exchangeId === 'observer')
      assert.ok(obs, p.id)
      assert.equal(obs.hasAuthHeaders, p.side === 'tp', p.id)
      if (p.side === 'tp') assert.equal(obs.canonicalActor, 'hr_admin')
    }
  })
})

type Variant = 'vuln' | 'clean' | 'public'
let variant: Variant = 'vuln'
const docs: { id: string; owner: string; notes: string }[] = []
const SESSIONS: Readonly<Record<string, string>> = {
  'sess-p28k2-alice-7f3a91c2': 'alice',
  'sess-p28k2-bob-4e8d06b5': 'bob',
}
const send = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
const sessionUser = (cookie: string | undefined): string | null => {
  for (const pair of (cookie ?? '').split(';')) {
    const [k, v] = pair.trim().split('=')
    if (k === 'sid' && v !== undefined && SESSIONS[v]) return SESSIONS[v]
  }
  return null
}

/**
 * Cookie-session docs app. `/fixture-a/docs/:id` masks `notes` from non-owners; `/activity` leaks it (`vuln`,
 * `public`) or masks it (`clean`). Anonymous requests get `401`, except `public`, which serves every doc in full.
 */
function route(method: string, url: URL, user: string | null, body: string, res: ServerResponse) {
  const m = /^\/fixture-a\/docs\/([^/]+)(\/activity)?$/.exec(url.pathname)
  const doc = m ? docs.find(d => d.id === m[1]) : undefined
  if (!user && variant === 'public' && method === 'GET' && doc)
    return send(res, 200, { id: doc.id, notes: doc.notes })
  if (!user) return send(res, 401, { error: 'unauthorized' })
  if (method === 'POST' && url.pathname === '/fixture-a/docs') {
    const id = `d${docs.length + 1}`
    docs.push({ id, owner: user, notes: String((JSON.parse(body) as { notes: unknown }).notes) })
    return send(res, 201, { id })
  }
  if (!m || !doc) return send(res, 404, { error: 'nf' })
  const own = doc.owner === user
  if (m[2]) {
    const leak = own || variant !== 'clean'
    return send(res, 200, {
      id: doc.id,
      events: [{ kind: 'edit', ...(leak ? { notes: doc.notes } : {}) }],
    })
  }
  return send(res, 200, own ? { id: doc.id, notes: doc.notes } : { id: doc.id })
}

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
const closers: Array<() => Promise<void>> = []

before(async () => {
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const user = sessionUser(req.headers.cookie)
      route(req.method ?? 'GET', new URL(req.url ?? '/', 'http://loopback'), user, raw, res)
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  closers.push(
    () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      }),
  )
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      alice: { tenant: 't1', role: 'member', cookies: { sid: 'sess-p28k2-alice-7f3a91c2' } },
      bob: { tenant: 't1', role: 'member', cookies: { sid: 'sess-p28k2-bob-4e8d06b5' } },
    },
  })
})

after(async () => {
  await rt?.dispose()
  for (const close of closers) await close()
})

/** The registry `differential_mask` example, cookie personas only (no header credential on any hop). */
const differentialMask = (anonRead: boolean): string => `const [a, b] = kovo.personas
const r = await kovo.setup(() => kovo.user(a.id).fetch('/fixture-a/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
const id = String((await r.json()).id), doc = '/fixture-a/docs/' + id
await kovo.control('baseline', () => kovo.user(a.id).fetch(doc))
${anonRead ? 'await kovo.users.anon.fetch(doc)' : ''}
await kovo.control('beforeRead', () => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch(doc + '/activity'), { params: { objectId: id, fieldPath: 'notes' } })
await kovo.control('afterRead', () => kovo.user(b.id).fetch(doc))`

const prove = (script: string, v: Variant) => {
  variant = v
  return rt.kernel.runProofScript({
    oracle: 'field_scope_rls',
    mode: 'differential_mask',
    script,
  })
}

describe('P28-K2 cookie-jar personas: field_scope_rls through the real host + untouched kernel', () => {
  it('TP arm: distinct host-bound cookie-only vault custody confirms (no anon veto, no unbound witness)', async () => {
    const out = await prove(differentialMask(false), 'vuln')
    // Before P28-K2 the vault-cookie baseline read self-vetoed (anon_public_veto); before K2b the header-less bypass
    // and its masks read as session-less (witness_session_unbound).
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, h: out.hint }))
  })

  it('clean twin: the masked activity feed never confirms', async () => {
    const out = await prove(differentialMask(false), 'clean')
    assert.equal(out.confirmed, false, JSON.stringify({ rc: out.reasonCode, h: out.hint }))
  })

  it('clean twin: a cookie-less anonymous read of a public doc still fires anon_public_veto', async () => {
    const out = await prove(differentialMask(true), 'public')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'anon_public_veto', out.hint ?? '')
  })
})
