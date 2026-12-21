/**
 * Sealed broker `wireAuthCustody` for a test-local prove `send` (or a recorded sim transcript) that dials its fixture
 * directly instead of riding a real `RequestBroker`. The custody is projected through the production broker primitives
 * (`BrokerWireAuthCustody` run-scoped HMAC key -> `projectWireAuthCustody` -> `hostWireAuthCustodyOf`), exactly as
 * live `recordV9Exchange` persists it: a persona hop's vault credentials (its `authorization` header and every cookie it
 * sent) are bound to its persona handle; an anonymous hop carries no vault credential and stays `unbound`. Never a
 * hand-written HMAC or binding.
 */
import assert from 'node:assert/strict'
import {
  BrokerWireAuthCustody,
  hostWireAuthCustodyOf,
  projectWireAuthCustody,
} from '../../src/server/boundary/transport/wire-auth-atoms.ts'
import type { HostWireAuthCustody } from '../../src/server/core/ports/kernel-host-ports.ts'

export interface CustodyHop {
  /** The persona the hop authenticated as; `null` for an anonymous (credential-free) hop. */
  readonly persona: string | null
  /** Pre-redaction outbound headers as sent. */
  readonly headers: Readonly<Record<string, string>>
  readonly url: URL
  /** The response's raw `Set-Cookie` lines (`Headers#getSetCookie()`). */
  readonly setCookie: readonly string[]
}

const headerOf = (h: Readonly<Record<string, string>>, name: string): string | undefined =>
  Object.entries(h).find(([k]) => k.toLowerCase() === name)?.[1]

/** One run's broker custody: every hop shares the run-scoped HMAC key, so equal credentials bind equal atoms. */
export function brokerWireCustody(runKey: string): (hop: CustodyHop) => HostWireAuthCustody {
  const custody = new BrokerWireAuthCustody()
  return hop => {
    const bearer = headerOf(hop.headers, 'authorization')?.trim()
    const cookies = new Map<string, string>()
    for (const pair of (headerOf(hop.headers, 'cookie') ?? '').split(';')) {
      const eq = pair.indexOf('=')
      if (eq > 0) cookies.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim())
    }
    const vaultHeaderNames = bearer ? ['authorization'] : []
    const vaulted = hop.persona !== null && (vaultHeaderNames.length > 0 || cookies.size > 0)
    const wireAuth = projectWireAuthCustody(custody, undefined, runKey, {
      outboundHeaders: hop.headers,
      attestedHeaderNames: vaulted ? vaultHeaderNames : [],
      url: hop.url,
      secrets: [],
      rawResponseHeaders: { 'set-cookie': [...hop.setCookie] },
      nowMs: 0,
      vault:
        hop.persona === null || !vaulted
          ? { kind: 'no_vault_credential' }
          : {
              kind: 'persona_vault',
              personaHandle: hop.persona,
              headers: new Map(bearer ? [['authorization', bearer]] : []),
              cookies,
            },
      jar: { kind: 'other' },
      callerAuthHeaderNames: [],
      authMutated: false,
      hostCookieSlotSwapped: false,
    })
    const provenance =
      hop.persona === null || !vaulted
        ? null
        : { personaHandle: hop.persona, vaultHeaderNames, vaultCookieNames: [...cookies.keys()] }
    const sealed = hostWireAuthCustodyOf(wireAuth, provenance)
    // Fail closed: a credentialed persona hop must bind to its persona; an anonymous hop must never bind.
    assert.equal(sealed.hostPersonaBinding.kind, provenance === null ? 'unbound' : 'persona')
    return sealed
  }
}
