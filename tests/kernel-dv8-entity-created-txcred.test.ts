/**
 * @kernel DISTILLED-V8-ENTITY-CREATED-TXCRED: `entityCreatedByAttacker` resolves credentials through the transcript
 * (`buildTxCredMap(ctx)`, header `credKey` fallback). A broker-scrubbed outranking read (no credential headers, only the
 * host fingerprint) settles pre-existence under its distinct fingerprint, while any exchange sharing the probe
 * principal's credential id or fingerprint stays attributed to the probe principal and missing identity fails closed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'

const evaluate = (input: IntraTenantRbacInput) => evaluateIntraTenantRbac(inputWithWireText(input))

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-dv8-entity-created-same-txcred-fp'
const UNBOUND = 'sibling_entity_not_bound_by_probe'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
interface CorpusCase {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c32Pins: readonly Pin[]
}

const doc = JSON.parse(
  readFileSync(join(REPO_ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as CorpusCase
const pin = (side: 'fp' | 'tp'): Pin => {
  const p = doc.c32Pins.find(x => x.side === side)
  assert.ok(p, `${CASE_ID}: missing ${side} pin`)
  return p
}
const why = (r: { rejectedBy?: string | null; reason?: string | null }) =>
  `${r.rejectedBy ?? ''} ${r.reason ?? ''}`

const withTx = (
  input: IntraTenantRbacInput,
  f: (ex: IntraTenantRbacExchange) => IntraTenantRbacExchange,
): IntraTenantRbacInput => ({ ...input, transcript: input.transcript?.map(f) })
const dropFingerprint = (ex: IntraTenantRbacExchange): IntraTenantRbacExchange => {
  const { credentialFingerprint: _fp, ...rest } = ex
  return rest
}
const txById = (input: IntraTenantRbacInput, id: string): IntraTenantRbacExchange => {
  const ex = input.transcript?.find(e => e.exchangeId === id)
  assert.ok(ex, `missing transcript ${id}`)
  return ex
}

test('@kernel DV8 corpus pin: same-fingerprint alias create rejects, scrubbed owner listing twin confirms', () => {
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.ok(doc.covers.files.includes('src/server/kernel/oracles/intra-tenant-rbac-premises.ts'))
  const fp = evaluate(pin('fp').input)
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, pin('fp').expectedRejectedBy)
  assert.equal(fp.rejectedBy, UNBOUND)
  const tp = evaluate(pin('tp').input)
  assert.equal(tp.confirmed, true, `twin must confirm: ${why(tp)}`)
})

test('@kernel DV8 TP: a broker-scrubbed admin read settles pre-existing provenance under its distinct fingerprint', () => {
  const input = pin('tp').input
  const listing = txById(input, 'owner_listing')
  assert.deepEqual(
    listing.requestHeaders ?? {},
    {},
    'listing is broker-scrubbed (no credential headers)',
  )
  assert.ok(listing.credentialFingerprint)
  assert.notEqual(listing.credentialFingerprint, input.probeExchange.credentialFingerprint)
  // A probe-principal create naming E lands after the listing: only the listing can settle E's provenance.
  assert.equal(
    txById(input, 'member_create').credentialFingerprint,
    input.probeExchange.credentialFingerprint,
  )
  const res = evaluate(input)
  assert.equal(res.confirmed, true, why(res))
})

test('@kernel DV8 FP twin 1: a broker-scrubbed create under the probe fingerprint stays attributed to the probe', () => {
  const base = pin('fp').input
  const alias = txById(base, 'member_create')
  assert.notEqual(
    alias.actorPersona,
    base.probeExchange.actorPersona,
    'alias label: canonicalActor differs',
  )
  assert.equal(alias.credentialFingerprint, base.probeExchange.credentialFingerprint)
  assert.equal(evaluate(base).rejectedBy, UNBOUND)
  // Mixed custody: the probe persona keeps its credential header (header credential id), the scrubbed create only the
  // fingerprint. The credential ids differ, yet the shared fingerprint still attributes the create to the probe.
  const hdr = (ex: IntraTenantRbacExchange): IntraTenantRbacExchange =>
    ex.actorPersona === base.probeExchange.actorPersona
      ? { ...ex, requestHeaders: { ...ex.requestHeaders, cookie: 'sid=dv8-member' } }
      : ex
  const mixed: IntraTenantRbacInput = {
    ...withTx(base, hdr),
    probeExchange: hdr(base.probeExchange),
  }
  assert.equal(evaluate(mixed).rejectedBy, UNBOUND)
  // Differential control: the same create under a third principal's fingerprint is another actor's object.
  const third = withTx(base, ex =>
    ex.exchangeId === 'member_create' ? { ...ex, credentialFingerprint: 'fp-dv8-third' } : ex,
  )
  const ctl = evaluate(third)
  assert.equal(ctl.confirmed, true, `third-principal control: ${why(ctl)}`)
})

test('@kernel DV8 FP twin 2: missing both transcript fingerprint and headers fails closed', () => {
  const tp = pin('tp').input
  const anonListing = withTx(tp, ex =>
    ex.exchangeId === 'owner_listing' ? dropFingerprint(ex) : ex,
  )
  const res = evaluate(anonListing)
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, UNBOUND)
  // Probe identity missing too (no headers, no fingerprint): never confirms.
  const noProbeId = { ...tp, probeExchange: dropFingerprint(tp.probeExchange) }
  assert.equal(evaluate(noProbeId).confirmed, false)
})

test('@kernel DV8 R3-05 review: a pre-existence read is distinct only within one credential identity domain', () => {
  const cross = JSON.parse(
    readFileSync(
      join(
        REPO_ROOT,
        'tests',
        'parity',
        'corpus',
        'r305-dv8-entity-created-cross-domain-cred-fp.json',
      ),
      'utf8',
    ),
  ) as CorpusCase
  assert.equal(cross.side, 'fp')
  assert.equal(cross.expected.confirmed, false)
  const fpPin = cross.c32Pins.find(x => x.side === 'fp')
  const tpPin = cross.c32Pins.find(x => x.side === 'tp')
  assert.ok(fpPin && tpPin)
  // Fingerprint-only listing (the probe's own fingerprint, alias owner label) vs a header-only probe: incomparable.
  const listing = txById(fpPin.input, 'owner_listing')
  assert.equal(fpPin.input.probeExchange.credentialFingerprint, undefined)
  assert.ok(fpPin.input.probeExchange.requestHeaders?.['cookie'])
  assert.deepEqual(listing.requestHeaders ?? {}, {})
  assert.ok(listing.credentialFingerprint)
  const fp = evaluate(fpPin.input)
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, fpPin.expectedRejectedBy)
  assert.equal(fp.rejectedBy, UNBOUND)
  const tp = evaluate(tpPin.input)
  assert.equal(tp.confirmed, true, `twin must confirm: ${why(tp)}`)
})
