/**
 * Sealed broker `wireAuthCustody` for a test-local prove `send` that dials its fixture with a bearer `authorization`
 * header instead of riding a real `RequestBroker`. The custody is projected through the production broker primitives
 * (`BrokerWireAuthCustody` run-scoped HMAC key -> `projectWireAuthCustody` -> `hostWireAuthCustodyOf`), exactly as
 * live `recordV9Exchange` persists it: a persona hop's vault `authorization` atom is bound to its persona handle, an
 * anonymous hop carries no atom and stays `unbound`. Never a hand-written HMAC or binding.
 */
import assert from 'node:assert/strict'
import type { IncomingHttpHeaders } from 'node:http'
import {
  BrokerWireAuthCustody,
  hostWireAuthCustodyOf,
  projectWireAuthCustody,
} from '../../src/server/boundary/transport/wire-auth-atoms.ts'
import type { HostWireAuthCustody } from '../../src/server/core/ports/kernel-host-ports.ts'

export interface BearerHop {
  /** The persona the hop authenticated as; `null` for an anonymous (credential-free) hop. */
  readonly persona: string | null
  /** Pre-redaction outbound headers as sent (a persona hop carries `authorization`). */
  readonly headers: Readonly<Record<string, string>>
  readonly url: URL
  /** Response headers as `fetch` exposes them (`Headers` joins nothing for `set-cookie`; read it via `getSetCookie`). */
  readonly response: Headers
}

/** One run's broker custody: every hop shares the run-scoped HMAC key, so equal credentials bind equal atoms. */
export function brokerBearerCustody(runKey: string): (hop: BearerHop) => HostWireAuthCustody {
  const custody = new BrokerWireAuthCustody()
  return hop => {
    const bearer = hop.persona === null ? undefined : hop.headers['authorization']
    const rawResponseHeaders: IncomingHttpHeaders = {
      ...Object.fromEntries(hop.response.entries()),
      'set-cookie': hop.response.getSetCookie(),
    }
    const wireAuth = projectWireAuthCustody(custody, undefined, runKey, {
      outboundHeaders: hop.headers,
      attestedHeaderNames: bearer === undefined ? [] : ['authorization'],
      url: hop.url,
      secrets: [],
      rawResponseHeaders,
      nowMs: 0,
      vault:
        hop.persona === null || bearer === undefined
          ? { kind: 'no_vault_credential' }
          : {
              kind: 'persona_vault',
              personaHandle: hop.persona,
              headers: new Map([['authorization', bearer]]),
              cookies: new Map(),
            },
      jar: { kind: 'other' },
      callerAuthHeaderNames: [],
      authMutated: false,
      hostCookieSlotSwapped: false,
    })
    const provenance =
      hop.persona === null || bearer === undefined
        ? null
        : { personaHandle: hop.persona, vaultHeaderNames: ['authorization'], vaultCookieNames: [] }
    const sealed = hostWireAuthCustodyOf(wireAuth, provenance)
    // Fail closed: a bearer persona hop must bind to its persona; an anonymous hop must never bind.
    assert.equal(sealed.hostPersonaBinding.kind, provenance === null ? 'unbound' : 'persona')
    return sealed
  }
}
