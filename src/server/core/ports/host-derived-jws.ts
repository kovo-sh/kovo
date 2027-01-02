/**
 * The JWS the broker derived from a persona's own one (`authMutation`) and sent in its place. It still spells the
 * persona's claims (`bad_sig` is one flipped bit away from the real token), so it is held like a vault value: the fields
 * are `#private`, and `JSON.stringify`, `structuredClone` and `Object.keys` of the handle show nothing. Only the prove
 * host's JWT settlement reads the line back.
 */

import type { WireBindingHmac } from './kernel-host-ports.ts'

/** Where the persona's JWT rides: the `Authorization: Bearer` header, or one cookie. */
export type DerivedJwsCarrier =
  | { readonly kind: 'authorization_bearer' }
  | { readonly kind: 'cookie'; readonly name: string }

/** Shortest token part masked: a shorter one is no credential, and masking it would rewrite unrelated text. */
const MASKED_PART_MIN_CHARS = 16
const MASK = '[redacted:jwt]'

/** The parts of a compact JWS that say who it speaks for or sign it (the JOSE header alone is public). */
function secretPartsOf(jws: string): readonly string[] {
  const [header = '', payload = '', signature = ''] = jws.split('.')
  return [jws, `${header}.${payload}`, payload, signature]
}

export class HostDerivedJws {
  readonly #carrier: DerivedJwsCarrier
  readonly #token: string
  readonly #secretParts: readonly string[]
  readonly #bind: (value: string) => WireBindingHmac

  /** `bind`: the sending broker's own HMAC of a wire value in this run. */
  constructor(
    carrier: DerivedJwsCarrier,
    token: string,
    original: string,
    bind: (value: string) => WireBindingHmac,
  ) {
    this.#carrier = carrier
    this.#token = token
    this.#bind = bind
    this.#secretParts = [...new Set([token, original].flatMap(secretPartsOf))]
      .filter(part => part.length >= MASKED_PART_MIN_CHARS)
      .sort((a, b) => b.length - a.length)
  }

  /** The credential as the broker's wire atoms name it: a lowercase header name or a cookie name, with its exact value. */
  get atom(): {
    readonly carrier: 'header' | 'cookie'
    readonly name: string
    readonly value: string
  } {
    return this.#carrier.kind === 'cookie'
      ? { carrier: 'cookie', name: this.#carrier.name, value: this.#token }
      : { carrier: 'header', name: 'authorization', value: `Bearer ${this.#token}` }
  }

  /** The broker's HMAC of {@link atom}'s value: equal to a wire atom's only when that very token was sent. */
  get valueHmac(): WireBindingHmac {
    return this.#bind(this.atom.value)
  }

  /** The request header line that carries the token and nothing else. */
  get headerLine(): readonly [name: string, value: string] {
    const { carrier, name, value } = this.atom
    return carrier === 'cookie' ? ['cookie', `${name}=${value}`] : [name, value]
  }

  /** `text` without a copy of either token that an app echoed; same length, so a body still fits its `Content-Length`. */
  mask(text: string): string {
    let out = text
    for (const part of this.#secretParts) out = out.replaceAll(part, MASK.padEnd(part.length, '*'))
    return out
  }
}
