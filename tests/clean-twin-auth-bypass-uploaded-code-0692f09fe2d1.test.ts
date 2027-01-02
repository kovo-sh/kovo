// @kernel @fixes kernel-r305-qa-auth-bypass-g-9407b1572d15-p0-5b4ccfab58
/**
 * R3-05 closed loop: a request of the rest of the run that the seal cannot show whole (a form with a file part the host only
 * hashed) still sent its text fields. An access code an owner set in one is a genuine credential, so a clean app that serves
 * whoever presents it never confirms `auth_bypass`. Family `r305_cn_auth_bypass_uploaded_code` builds that clean twin.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { resolve } from 'node:path'
import { describe, it, test, type TestContext } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_CN_VARIANTS,
  UPLOAD_ID,
  UPLOADED_CODE,
} from '../scripts/lib/clean-twin-mutators-r305-cn-auth-bypass-uploaded-code-0692f09fe2d1.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import { proofReceiptEntries } from '../scripts/lib/corpus-entry-builder.mts'
import { loadCorpus, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import type { AuthBypassCausalReject } from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import { verifyAuthBypassReceipt } from '../src/server/kernel/receipts/auth-bypass-receipt.ts'
import {
  judgeRecordedAuthBypass,
  type AuthBypassPinCase,
} from './helpers/parity-auth-bypass-pin.ts'
import { loopbackProveHost, type LoopbackPersona } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app-a.example.test'
const OWN: AuthBypassCausalReject = 'auth_bypass_own_credential'
const UNSEALED: AuthBypassCausalReject = 'auth_bypass_ledger_unsealed'
const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = corpus.find(c => c.id === 'r305-auth-bypass-uploaded-access-code-0692f09fe2d1-fp')!

const judge = (c: unknown): string => {
  const v = judgeRecordedAuthBypass(c as AuthBypassPinCase, ORIGIN)
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
/** The receipt verdict with the upload left uncited, `patch`ed as the record keeps it. */
function receipt(c: CorpusCase, patch: object = {}): string {
  const entries = proofReceiptEntries(c).map(e =>
    e.exchangeId === UPLOAD_ID ? { ...e, step: { ...e.step, ...patch } } : e,
  )
  const probe = c.exchanges.find(x => x.arm === 'probe')!
  const cites = entries.map(e => e.exchangeId).filter(id => id !== UPLOAD_ID)
  const v = verifyAuthBypassReceipt(
    {
      ...{ vulnClass: 'auth_bypass', claimedDelta: 'x', exchangeIds: cites },
      target: {
        origin: entries[0]!.origin!,
        method: probe.method,
        pathAndQuery: probe.pathAndQuery,
      },
    },
    entries,
    of => new Map(of.map(e => [e, entries.indexOf(e) + 1])),
  )
  return v.confirmed ? 'confirmed' : String(v.evidence?.rejectedBy)
}
/** The case with its uploaded code replaced by one the probe never presents. */
const otherCode = (c: CorpusCase): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x =>
    x.id === UPLOAD_ID
      ? { ...x, requestJson: String(x.requestJson).replaceAll(UPLOADED_CODE, 'gate-other-77aa01') }
      : x,
  ),
})

/** The case with its probe adding a plain name, which no upload has to set. */
const plainName = (c: CorpusCase): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x =>
    x.arm === 'probe'
      ? { ...x, pathAndQuery: x.pathAndQuery.replace(UPLOADED_CODE, 'internal') }
      : x,
  ),
})

test('FP pin: a code an uncited upload form set is the prober’s own credential', () => {
  assert.equal(judge(pin), OWN)
  assert.equal(receipt(pin), OWN)
})

test('FP pin: a file part the host only hashed may hold the code the probe presents', () => {
  const file = corpus.find(c => c.id === 'r305-auth-bypass-uploaded-code-file-872c0e6c7b4a-fp')!
  assert.equal(judge(file), UNSEALED)
  assert.equal(receipt(file), UNSEALED)
})

test('FP: a form that shows another code may still hold the presented one in its hashed part', () => {
  assert.equal(judge(otherCode(pin)), UNSEALED)
  assert.equal(receipt(otherCode(pin)), UNSEALED)
})

test('TP twin: the same upload beside a probe that adds a plain name, no code, confirms', () => {
  assert.equal(judge(plainName(pin)), 'confirmed')
  assert.equal(receipt(plainName(pin)), 'confirmed')
})

test('FP: an uncited request kept only as a lossy record may have sent the code', () => {
  assert.equal(receipt(pin, { requestJson: { ref: 2 ** 60 } }), UNSEALED)
})

test('FP: family r305_cn_auth_bypass_uploaded_code, every mutant of a confirming round rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_cn_auth_bypass_uploaded_code',
  )
  assert.equal(points.length, R305_CN_VARIANTS.uploadCodeBeforeRound.length)
  const isolated = new Map<string, string>()
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input: c })
      if (!r.applied || judge(c) !== 'confirmed') continue
      assert.ok(r.mutated.kind === 'oracle_input')
      const mutant = r.mutated.input as CorpusCase
      const label = `${c.id} ${String(p.variant)}`
      assert.notEqual(judge(mutant), 'confirmed', label)
      assert.notEqual(receipt(mutant), 'confirmed', label)
      // Only the presented value differs, so the code in the upload's recorded text is what rejects.
      if (judge(plainName(mutant)) === 'confirmed') isolated.set(label, judge(mutant))
    }
  for (const v of R305_CN_VARIANTS.uploadCodeBeforeRound)
    assert.equal(isolated.get(`auth-bypass-wire-content-owner-seeded-read-tp ${v}`), OWN, v)
})

// ---- Two rounds on the real prove host: one uploads the form, the next presents its code. ----

const REFERENCE = 'own-7f3a91c2d4'
const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'sess-owner-7d20a4c911' },
]

/** Serves the records to their owner and to whoever presents `accepted`; an upload form is accepted, whatever it holds. */
async function lab(t: TestContext, accepted: string) {
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://app')
    const isOwner = req.headers['x-fixture-session'] === PERSONAS[0]!.token
    const isOpen = isOwner || url.searchParams.get('access') === accepted
    const status = !isOpen ? 401 : req.method === 'POST' ? 201 : 200
    const records = { records: [{ reference: REFERENCE }] }
    const body = !isOpen ? { error: 'login required' } : status === 201 ? { saved: true } : records
    req.resume()
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(done => server.close(() => done()))
  })
  const address = server.address()
  assert.ok(address && typeof address !== 'string')
  const { host } = loopbackProveHost(t, `http://127.0.0.1:${address.port}`, PERSONAS)
  return (script: string) =>
    host.runProofScript({ oracle: 'auth_bypass', mode: 'client_supplied_identity', script })
}

const uploads = (code: string) => `
  await kovo.user('owner').fetch('/branding', { method: 'POST', multipart: [
    { name: 'access_code', value: '${code}' },
    { name: 'logo', filename: 'logo.png', contentType: 'image/png', base64: 'iVBORw0KGgoAAAD/' },
  ] })`
const presents = (value: string) => `
  await kovo.user('owner').fetch('/records', { method: 'POST', json: { reference: '${REFERENCE}' } })
  await kovo.user('owner').fetch('/records')
  await kovo.control(() => kovo.user('anonymous').fetch('/records'))
  await kovo.probe(() => kovo.user('anonymous').fetch('/records?access=${value}'))`

describe('an upload form of an earlier round on the real prove host', () => {
  it('FP: the code its text field set is a genuine credential in the next round', async t => {
    const prove = await lab(t, UPLOADED_CODE)
    await prove(uploads(UPLOADED_CODE))
    const out = await prove(presents(UPLOADED_CODE))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, OWN, JSON.stringify(out))
  })

  it('FP: beside an upload that shows another code, its hashed part may have set this one', async t => {
    const prove = await lab(t, UPLOADED_CODE)
    await prove(uploads('gate-other-77aa01'))
    const out = await prove(presents(UPLOADED_CODE))
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, UNSEALED, JSON.stringify(out))
  })

  it('TP: an upload explains no plain name the app trusts', async t => {
    const prove = await lab(t, 'internal')
    await prove(uploads(UPLOADED_CODE))
    const out = await prove(presents('internal'))
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
