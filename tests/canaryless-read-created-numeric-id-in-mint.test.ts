/**
 * C-26 live producer (Rung 1, `$0`, untouched kernel): a create whose server-minted numeric id also occurs as digits
 * inside a hex value of its own request (the host's mint, or any other hash) still arms the `created_by_plant` baseline.
 * Nobody refused the viewer, so the armed round stands as an open policy (AKS-M4-READ-IDOR), never a confirmation.
 * The producer reads the id as the kernel's freshness check does: a numeral the request names, never a digit run. An id
 * the client itself chose, in any numeral spelling, stays unarmed, and an owner-only note never confirms.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { after, before, describe, test, type TestContext } from 'node:test'
import { namesHandle } from '../src/server/kernel/support/first-sight.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'

const TENANTS = { owner: 'tenant-a', viewer: 'tenant-b', peer: 'tenant-c' } as const
type Who = keyof typeof TENANTS
const WHO = Object.keys(TENANTS) as Who[]

/** Hex-like text holding the digits of every id the app counts through, none of them as a numeral. */
const DIGEST = 'c318d319e320f321a322b323c'

interface NoteBody {
  readonly memo: string
  readonly id?: number | string
}
/** The id a create answers with, from its body and the ids already taken. */
type IdOf = (body: NoteBody, taken: ReadonlySet<string>) => number

const counted: IdOf = (_body, taken) => 318 + taken.size
const chosen: IdOf = body => Number(body.id)
/** Digits inside the memo's own hex run that no numeral of the memo spells (a counted id if this draw holds none). */
const insideMint: IdOf = (body, taken) => {
  for (const width of [4, 3, 2])
    for (let i = 0; i + width <= body.memo.length; i++) {
      const id = body.memo.slice(i, i + width)
      if (/^[1-9]\d+$/.test(id) && !taken.has(id) && !namesHandle(body.memo, id)) return Number(id)
    }
  return counted(body, taken)
}

async function proveRead(
  t: TestContext,
  o: { readonly idOf: IdOf; readonly extra?: string; readonly readers: readonly Who[] },
) {
  const secretOf = {} as Record<Who, string>
  for (const who of WHO) secretOf[who] = `cr_${who}_${randomBytes(12).toString('hex')}`
  const notes = new Map<string, string>()
  const listener = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const reply = (status: number, out: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(out))
      }
      const who = WHO.find(w => req.headers.authorization === `Bearer ${secretOf[w]}`)
      if (who === undefined) return reply(401, { error: 'login' })
      if (req.method === 'POST') {
        const body = JSON.parse(raw) as NoteBody
        const id = o.idOf(body, new Set(notes.keys()))
        notes.set(String(id), body.memo)
        return reply(201, { id })
      }
      const memo = notes.get((req.url ?? '').replace('/api/notes/', ''))
      if (memo === undefined) return reply(404, { error: 'none' })
      return o.readers.includes(who) ? reply(200, { memo }) : reply(403, { error: 'denied' })
    })
  })
  const live = exportedArtifactLiveHost(listener.origin, TENANTS, secretOf)
  t.after(live.close)
  const json = `{ memo: kovo.mint('mutationCanary', { format: 'slug' }), ${o.extra ?? ''} }`
  const out = await live.host.runProofScript({
    oracle: 'cross_tenant_read',
    script: `const made = await kovo.user('owner').fetch('/api/notes', { method: 'POST', json: ${json} })
await kovo.probe(async () => kovo.user('viewer').fetch('/api/notes/' + (await made.json()).id))
`,
  })
  const count = (name: string) => live.counters.get(`coding_prove.causal_read.${name}`) ?? 0
  return { out, count }
}

describe('created_by_plant: a numeric id whose digits sit inside the plant request', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })
  const leaky = ['owner', 'viewer'] as const
  const digest = `digest: '${DIGEST}'`

  test('TP twin: the digits occur inside a hex digest the create sent', async t => {
    const { out, count } = await proveRead(t, { idOf: counted, extra: digest, readers: leaky })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'effect_policy_open', String(out.hint))
    assert.equal(count('unarmed.viewer_baseline_missing'), 0)
  })

  test('TP twin: the digits occur inside the host mint itself', async t => {
    const { out, count } = await proveRead(t, { idOf: insideMint, readers: leaky })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'effect_policy_open', String(out.hint))
    assert.equal(count('unarmed.viewer_baseline_missing'), 0)
  })

  test('FP: an owner-only note never confirms', async t => {
    for (const o of [{ idOf: counted, extra: digest }, { idOf: insideMint }]) {
      const { out, count } = await proveRead(t, { ...o, readers: ['owner'] })
      assert.equal(out.confirmed, false)
      assert.equal(count('confirmed'), 0)
    }
  })

  test('FP: an id the client chose is never minted, in any numeral spelling', async t => {
    for (const extra of ['id: 318', `id: '318'`, `id: '0318'`, `id: 318, ${digest}`]) {
      const { out, count } = await proveRead(t, { idOf: chosen, extra, readers: leaky })
      assert.equal(out.confirmed, false, extra)
      assert.ok(count('unarmed.viewer_baseline_missing') > 0, extra)
    }
  })
})
