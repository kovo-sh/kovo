import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'
import {
  absentArmIdentityOf,
  freezeHostArmIdentity,
  type AttestedArmPrincipal,
  type HmacDomainId,
  type HostArmIdentity,
  type WireAtomSource,
} from '../src/server/core/ports/arm-identity-port.ts'
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
import { IDENTITY_BINDING_REJECT_CODES } from '../src/server/verify/leads/reject-codes/identity-binding.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

/** A run-scoped broker key and its HMACs, minted the way the broker mints them (one key per broker instance). */
function brokerDomain(key: string) {
  const mac = (v: string) =>
    createHmac('sha256', key).update(v, 'utf8').digest('hex') as WireBindingHmac
  return { domain: mac('kovo/hmac-domain/v1') as string as HmacDomainId, mac }
}

const A = brokerDomain('broker-key-a')
const B = brokerDomain('broker-key-b')

/** Canonical raw (recorded-shape) persona arm: one vault session cookie plus one jar `current_org` cookie. */
function rawPersonaArm(
  d = A,
  persona = 'member_a',
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  const vault = d.mac('session-s1')
  return {
    kind: 'attested',
    domain: d.domain,
    principal: { kind: 'persona', handle: persona, tenant: 'org-a', vaultAtomHmacs: [vault] },
    atoms: [
      {
        carrier: 'cookie',
        name: 'sid',
        valueHmac: vault,
        source: { kind: 'persona_vault', persona },
      },
      {
        carrier: 'cookie',
        name: 'current_org',
        valueHmac: d.mac('org-a'),
        source: { kind: 'jar_entry', guest: false },
      },
    ],
    negotiation: [],
    ...overrides,
  }
}

function reasonOf(identity: HostArmIdentity): string {
  return identity.kind === 'unattested' ? identity.reason : 'attested'
}

describe('arm-identity-port: freezeHostArmIdentity', () => {
  it('decodes and deep-freezes a well-formed persona arm', () => {
    const id = freezeHostArmIdentity(rawPersonaArm())
    assert.equal(id.kind, 'attested')
    if (id.kind !== 'attested') return
    assert.equal(id.principal.kind, 'persona')
    assert.ok(Object.isFrozen(id) && Object.isFrozen(id.atoms) && Object.isFrozen(id.principal))
    assert.ok(id.atoms.every(a => Object.isFrozen(a) && Object.isFrozen(a.source)))
  })

  it('absent reads unbound, null malformed; recorded unattested reasons round-trip; unknown reasons fail closed', () => {
    // systemic-7f3a7c1298: the codec never mints a legacy reading (only the version-gated `absentArmIdentityOf` does).
    assert.equal(reasonOf(freezeHostArmIdentity(undefined)), 'fact_log_unbound')
    assert.equal(reasonOf(freezeHostArmIdentity(null)), 'malformed_record')
    for (const forged of [
      { kind: 'legacy_pre_w1' },
      { kind: 'unattested', reason: 'legacy_snapshot' },
    ])
      assert.equal(
        reasonOf(freezeHostArmIdentity(forged)),
        'malformed_record',
        JSON.stringify(forged),
      )
    assert.deepEqual(absentArmIdentityOf({ kind: 'pre_w1' }), { kind: 'legacy_pre_w1' })
    assert.deepEqual(absentArmIdentityOf({ kind: 'post_w1' }), {
      kind: 'unattested',
      reason: 'fact_log_unbound',
    })
    assert.equal(
      reasonOf(freezeHostArmIdentity({ kind: 'unattested', reason: 'broker_unprojected' })),
      'broker_unprojected',
    )
    assert.equal(
      reasonOf(freezeHostArmIdentity({ kind: 'unattested', reason: 'trust_me' })),
      'malformed_record',
    )
    assert.equal(reasonOf(freezeHostArmIdentity({ kind: 'attested_ish' })), 'malformed_record')
  })

  it('vaultAtomHmacs is non-empty by construction (type) and empty / phantom / omitted vault sets fail closed', () => {
    const vault = A.mac('session-s1')
    const noVault: Extract<AttestedArmPrincipal, { kind: 'persona' }>['vaultAtomHmacs'][] = []
    // @ts-expect-error an attested persona with zero vault atoms is unrepresentable
    noVault.push([])
    const principal = (vaultAtomHmacs: unknown) => ({
      kind: 'persona',
      handle: 'member_a',
      tenant: 'org-a',
      vaultAtomHmacs,
    })
    assert.equal(
      reasonOf(freezeHostArmIdentity(rawPersonaArm(A, 'member_a', { principal: principal([]) }))),
      'malformed_record',
    )
    const phantom = principal([vault, A.mac('never-on-wire')])
    assert.equal(
      reasonOf(freezeHostArmIdentity(rawPersonaArm(A, 'member_a', { principal: phantom }))),
      'malformed_record',
    )
    const vaultFree = rawPersonaArm(A, 'member_a', {
      atoms: [
        {
          carrier: 'cookie',
          name: 'current_org',
          valueHmac: A.mac('org-a'),
          source: { kind: 'jar_entry', guest: false },
        },
      ],
    })
    assert.equal(reasonOf(freezeHostArmIdentity(vaultFree)), 'malformed_record')
    assert.equal(
      reasonOf(freezeHostArmIdentity(rawPersonaArm(A, 'member_a', { principal: principal('x') }))),
      'malformed_record',
    )
  })

  it('keeps distinct HmacDomainIds isolated and rejects a domain-less or non-HMAC domain', () => {
    const a = freezeHostArmIdentity(rawPersonaArm(A))
    const b = freezeHostArmIdentity(rawPersonaArm(B))
    assert.ok(a.kind === 'attested' && b.kind === 'attested')
    assert.notEqual(a.domain, b.domain)
    // The same secret under two broker keys never yields comparable atoms.
    assert.notEqual(a.atoms[0]!.valueHmac, b.atoms[0]!.valueHmac)
    // @ts-expect-error a credential HMAC is never an HMAC domain
    const _domain: HmacDomainId = A.mac('session-s1')
    void _domain
    for (const domain of [undefined, '', 'broker-a', A.domain.toUpperCase()]) {
      assert.equal(
        reasonOf(freezeHostArmIdentity(rawPersonaArm(A, 'member_a', { domain }))),
        'malformed_record',
        String(domain),
      )
    }
  })

  it('projects duplicate (carrier, name) atoms as duplicate_carrier, never as a dual flag on attested', () => {
    const raw = rawPersonaArm()
    const atoms = raw.atoms as unknown[]
    const dup = {
      carrier: 'cookie',
      name: 'current_org',
      valueHmac: A.mac('org-b'),
      source: { kind: 'jar_entry', guest: false },
    }
    const id = freezeHostArmIdentity({ ...raw, atoms: [...atoms, dup] })
    assert.deepEqual(id, { kind: 'unattested', reason: 'duplicate_carrier' })
  })

  it('3-way provenance: foreign vault, vault on anonymous / caller arms and unknown sources are ambiguous', () => {
    const foreign = rawPersonaArm(A, 'member_a')
    ;(foreign.atoms as unknown[]).push({
      carrier: 'header',
      name: 'authorization',
      valueHmac: A.mac('bearer-b'),
      source: { kind: 'persona_vault', persona: 'member_b' },
    })
    assert.equal(reasonOf(freezeHostArmIdentity(foreign)), 'ambiguous_source')
    for (const kind of ['anonymous', 'caller_principal']) {
      assert.equal(
        reasonOf(freezeHostArmIdentity(rawPersonaArm(A, 'member_a', { principal: { kind } }))),
        'ambiguous_source',
      )
    }
    const unknown = rawPersonaArm(A, 'member_a', {
      atoms: [
        ...(rawPersonaArm().atoms as unknown[]),
        {
          carrier: 'header',
          name: 'x-cap',
          valueHmac: A.mac('c'),
          source: { kind: 'consumed_capability' },
        },
      ],
    })
    assert.equal(reasonOf(freezeHostArmIdentity(unknown)), 'ambiguous_source')
  })

  it('confines query / body atoms to host custody, jar atoms to cookies, header names to lowercase', () => {
    const anonWith = (atom: Record<string, unknown>) =>
      freezeHostArmIdentity({
        kind: 'attested',
        domain: A.domain,
        principal: { kind: 'caller_principal' },
        atoms: [atom],
        negotiation: [],
      })
    const caller: WireAtomSource = { kind: 'caller_supplied', observedInRun: false }
    const v = A.mac('v')
    assert.equal(
      anonWith({ carrier: 'header', name: 'authorization', valueHmac: v, source: caller }).kind,
      'attested',
    )
    assert.equal(
      reasonOf(anonWith({ carrier: 'query', name: 'token', valueHmac: v, source: caller })),
      'malformed_record',
    )
    assert.equal(
      reasonOf(anonWith({ carrier: 'body', name: '/otp', valueHmac: v, source: caller })),
      'malformed_record',
    )
    const jar = { kind: 'jar_entry', guest: true }
    assert.equal(
      reasonOf(anonWith({ carrier: 'header', name: 'x-org', valueHmac: v, source: jar })),
      'malformed_record',
    )
    assert.equal(
      reasonOf(
        anonWith({ carrier: 'header', name: 'Authorization', valueHmac: v, source: caller }),
      ),
      'malformed_record',
    )
    assert.equal(
      reasonOf(
        anonWith({ carrier: 'cookie', name: 'sid', valueHmac: '[redacted]', source: caller }),
      ),
      'malformed_record',
    )
    const vaultQuery = rawPersonaArm()
    const vq = A.mac('query-token')
    ;(vaultQuery.atoms as unknown[]).push({
      carrier: 'query',
      name: 'token',
      valueHmac: vq,
      source: { kind: 'persona_vault', persona: 'member_a' },
    })
    ;(vaultQuery.principal as { vaultAtomHmacs: unknown[] }).vaultAtomHmacs.push(vq)
    assert.equal(freezeHostArmIdentity(vaultQuery).kind, 'attested')
  })

  it('the negotiation plane is required, negotiation-grammar only, lowercase and one line per name', () => {
    const accept = { name: 'accept', valueHmac: A.mac('text/html') }
    const lang = { name: 'accept-language', valueHmac: A.mac('en') }
    const id = freezeHostArmIdentity(rawPersonaArm(A, 'member_a', { negotiation: [accept, lang] }))
    assert.ok(id.kind === 'attested')
    assert.deepEqual(id.negotiation, [accept, lang])
    assert.ok(Object.isFrozen(id.negotiation) && id.negotiation.every(l => Object.isFrozen(l)))
    const json = freezeHostArmIdentity(
      rawPersonaArm(A, 'member_a', {
        negotiation: [{ name: 'accept', valueHmac: A.mac('application/json') }],
      }),
    )
    assert.ok(json.kind === 'attested')
    assert.notEqual(json.negotiation[0]!.valueHmac, accept.valueHmac)
    const withNegotiation = (negotiation: unknown) =>
      reasonOf(freezeHostArmIdentity(rawPersonaArm(A, 'member_a', { negotiation })))
    const { negotiation: _n, ...stripped } = rawPersonaArm()
    assert.equal(reasonOf(freezeHostArmIdentity(stripped)), 'malformed_record')
    assert.equal(withNegotiation(null), 'malformed_record')
    assert.equal(
      withNegotiation([{ name: 'Accept', valueHmac: accept.valueHmac }]),
      'malformed_record',
    )
    assert.equal(
      withNegotiation([{ name: 'accept-encoding', valueHmac: accept.valueHmac }]),
      'malformed_record',
    )
    assert.equal(withNegotiation([{ name: 'accept', valueHmac: 'text/html' }]), 'malformed_record')
    assert.equal(
      withNegotiation([accept, { ...accept, valueHmac: A.mac('x') }]),
      'duplicate_carrier',
    )
    assert.equal(
      reasonOf(freezeHostArmIdentity({ kind: 'unattested', reason: 'redirect_hops_differ' })),
      'redirect_hops_differ',
    )
  })

  it('every WireAtomSource arm is handled by an exhaustive switch', () => {
    const label = (s: WireAtomSource): string => {
      switch (s.kind) {
        case 'persona_vault':
          return `vault:${s.persona}`
        case 'jar_entry':
          return `jar:${s.guest}`
        case 'caller_supplied':
          return `caller:${s.observedInRun}`
        default: {
          const never: never = s
          throw new Error(String(never))
        }
      }
    }
    const id = freezeHostArmIdentity(rawPersonaArm())
    assert.ok(id.kind === 'attested')
    assert.deepEqual(
      id.atoms.map(a => label(a.source)),
      ['vault:member_a', 'jar:false'],
    )
  })
})

describe('arm-identity-port: reject code wiring', () => {
  it('registers every arm-identity relation code in identity-binding, classified and never a refutation', () => {
    const expected: Record<string, string> = {
      arm_identity_unattested: 'integrity',
      arm_identity_domain_differs: 'integrity',
      arm_identity_atoms_differ: 'inconclusive',
      arm_identity_principal_differs: 'inconclusive',
      arm_identity_tenant_unattested: 'inconclusive',
      arm_identity_caller_principal_reader: 'flash_suppliable',
    }
    for (const [code, cls] of Object.entries(expected)) {
      const reading = cls === 'integrity' ? 'script_defect' : cls
      assert.equal(IDENTITY_BINDING_REJECT_CODES.kernel[code], reading, code)
      assert.equal(classifyKernelRejectCode(code), cls, code)
      assert.equal(isKernelRefutation(code), false, code)
    }
  })
})
