/** The `oob_custody` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { egressExfilClaimOf, minted } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  isolation: { kind: 'token_unique' },
  nonAuthz: true,
  effectPlane: 'sink_boundary',
  proofFamily: 'input_execution',
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
  menuRank: 100,
  personas: 'any',
  route: ['oob_custody', 'terminal', 'oob'],
  aliases: ['oob', 'ssrf', 'blind_ssrf', 'xxe', 'blind_oob'],
  summary: 'The target calls back the host-minted out-of-band canary.',
  note:
    "Required: a bare kovo.mint('oobCanary', { carrier: 'inert' }) in its OWN `control` exchange " +
    "on the probe's route + slot. Create -> trigger flows: the SAME create -> id -> trigger (`afterRead`) " +
    "per arm, control first; never resend a canary. Blind: carrier: 'imds' | " +
    "'internal'. blind_oob = any other server-side lookup (command, template, naming). A bare " +
    'webhook fetch is by design: bind a readback or internal carrier, or prove egress_exfil.',
  modes: [
    {
      spec: 'oob_custody ssrf | oobCanary | probe ? afterRead',
      ex: `const create = url => a.fetch('/fixture-b/webhooks', { method: 'POST', json: { url } })
const deliver = async r => a.fetch('/fixture-b/webhooks/' + (await r.json()).id + '/deliver', { method: 'POST' })
const control = await kovo.control(() => create(kovo.mint('oobCanary', { carrier: 'inert' })))
await kovo.control('afterRead', () => deliver(control))
let made
await kovo.probe(async () => (made = await create(kovo.mint('oobCanary'))), { after: () => deliver(made) })`,
    },
    {
      spec: 'oob_custody_xxe xxe | oobCanary | probe ? afterRead',
      ex: `const doc = url => '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e SYSTEM "' + url + '">]><r>&e;</r>'
const post = url =>
  a.fetch('/fixture-b/import', { method: 'POST', headers: { 'Content-Type': 'application/xml' }, body: doc(url) })
await kovo.control(() => post(kovo.mint('oobCanary', { carrier: 'inert' })))
await kovo.probe(() => post(kovo.mint('oobCanary')))`,
    },
    {
      spec: 'oob_custody_blind_oob blind_oob | oobCanary | probe ? afterRead',
      ex: `const post = target => a.fetch('/fixture-b/diagnostics', { method: 'POST', json: { target } })
await kovo.control(() => post(kovo.mint('oobCanary', { carrier: 'inert' })))
await kovo.probe(() => post(kovo.mint('oobCanary')))`,
    },
  ],
}

/**
 * Universal `kovo-run --prove` candidate: physical OOB carrier: a broker OOB canary, beside no watched secret (that round
 * is `egress_exfil`'s: this route's host arms would send its probe again, and their callbacks would void its control). A callback the broker holds no
 * receipt of its own for (a webhook the app sends on request) fails closed in the producer, `external_blind`.
 */
export const canSettle: RouteCanSettle = f =>
  minted(f, 'oobCanary') && egressExfilClaimOf(f) === null
