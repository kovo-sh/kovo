/**
 * Rung 1 (`<5s`, `$0`, loopback only): the three requests the `auth_bypass` note asks for on a shipped default credential,
 * sent in the note's own order through the production prove host.
 *   - Tier 1 refuses the round as value-gated, and the sealed capsule holds the gated credential for Tier 2;
 *   - CLEAN: the same value held for a persona is excluded by name, and a round that lacks either refusal reads as `none`.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import type { NamedSecret } from '../src/server/redact.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { anonCrossingProofOf } from '../src/server/verify/policy-corroboration/anon-crossing-proof.ts'
import {
  gatedCredentialOf,
  unissuedGatedCredentialOf,
} from '../src/server/verify/policy-corroboration/gated-credential.ts'
import { credentialSpellingsOf } from '../src/server/verify/policy-corroboration/shipped-credential-literal.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'

const SHIPPED = 'svc-Default-7f3a91c2e4'
const WRONG = 'svc-Another-0b5d77a1f9'
const RECORD = '/api/internal/records/17'
const PERSONA_SECRET: NamedSecret = { value: SHIPPED, placeholder: '[persona:olga:secret]' }

useAuthzLoopbackHost()

/** A record service that lets in its own users, and whoever presents the token it ships with. */
async function serveApp(): Promise<AppCopy> {
  let note = 'empty'
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const isLetIn =
        USERS.has(req.headers.authorization ?? '') || req.headers['x-service-token'] === SHIPPED
      if (isLetIn && req.method === 'PUT')
        note = String((JSON.parse(raw) as { note: unknown }).note)
      res
        .writeHead(isLetIn ? 200 : 401, { 'content-type': 'application/json' })
        .end(
          JSON.stringify(isLetIn ? { id: 17, owner: 'olga', note } : { error: 'unauthenticated' }),
        )
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

/** The sealed round: the bare refusal, the refusal of another value, then the shipped value. */
async function sealed() {
  const { rows, out, why } = await proveOnForks({
    ...{ oracle: 'auth_bypass', tenants: ONE_WORKSPACE, guard: 'none', serve: serveApp },
    script: `
const { anon } = kovo.users
const read = token => anon.fetch('${RECORD}', token ? { headers: { 'x-service-token': token } } : {})
await kovo.user('olga').fetch('${RECORD}', { method: 'PUT', json: { note: kovo.mint('victimCanary') } })
await kovo.user('olga').fetch('${RECORD}')
await kovo.control(() => read())
await read('${WRONG}')
await kovo.probe(() => read('${SHIPPED}'))`,
  })
  const row = rows.find(r => r.snapshot.facts.some(f => f.exchangeId === r.snapshot.claims.probe))
  assert.ok(row, why)
  return { snapshot: row.snapshot, out }
}

function crossingOf(s: KernelInputSnapshotV1, secrets: readonly NamedSecret[]): string | null {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe)
  const read = { hasAnonymousWriteEffect: false, isWithheldElsewhere: false }
  return anonCrossingProofOf(s, probe, { ...read, anonymousRefusals: [], secrets })?.kind ?? null
}

describe('a shipped default credential', () => {
  it('has its three requests in the auth_bypass note, in order', () => {
    const note = describeOracles().find(r => r.canonical === 'auth_bypass')?.note ?? ''
    assert.match(
      note,
      /Shipped default credential.*\(1\) the bare `control`.*refused.*\(2\).*wrong value.*refused.*\(3\) the `probe`.*shipped value, answered 2xx/,
    )
    assert.match(note, /never confirms on the wire alone: it goes to policy review/)
  })

  it('is refused at Tier 1, found for Tier 2, and excluded by name when a persona holds it', async () => {
    const { snapshot, out } = await sealed()
    assert.equal(out.confirmed, false)
    assert.match(JSON.stringify(out), /value.gated/)

    const gated = gatedCredentialOf(snapshot, [])
    assert.ok(gated.kind === 'found')
    const { refs, credential } = gated.reading
    assert.equal(refs.probe, snapshot.claims.probe)
    assert.equal(refs.carrier, 'header x-service-token')
    const shipped = new Set(credentialSpellingsOf(SHIPPED))
    assert.ok(credential.spellings.some(v => shipped.has(v)))
    const statusOf = (id: string) => snapshot.facts.find(f => f.exchangeId === id)?.status
    assert.deepEqual([refs.withoutValue, refs.withOtherValue].map(statusOf), [401, 401])
    assert.equal(crossingOf(snapshot, []), 'gated_credential')

    // CLEAN: the operator gave the very value to a persona.
    const held = [PERSONA_SECRET]
    assert.deepEqual(gatedCredentialOf(snapshot, held), { kind: 'excluded_persona_secret' })
    assert.equal(unissuedGatedCredentialOf(snapshot, held, { kind: 'disclosure' }), 'none')
    assert.equal(crossingOf(snapshot, held), null)

    // SYNTHETIC: the same round with one of the two refusals missing. The host may have sent a wrong value of its own.
    const isRefused = (f: KisFact): boolean => f.status === 401
    const isBare = (f: KisFact): boolean => f.requestHeaders?.['x-service-token'] === undefined
    const without = (is: (f: KisFact) => boolean): KernelInputSnapshotV1 => ({
      ...snapshot,
      facts: snapshot.facts.filter(f => !is(f)),
    })
    for (const twin of [
      without(f => isRefused(f) && isBare(f)),
      without(f => isRefused(f) && !isBare(f)),
    ])
      assert.deepEqual(gatedCredentialOf(twin, []), { kind: 'none' })
  })
})
