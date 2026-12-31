/**
 * The proof Kovo hands to a sign-in page of the lab (`labIdpProof`), for `form-login-write-guard.ts`: it is for the service
 * that shows the page, so it leaves in one request to that origin and in no other request of the browser.
 */
import { searchSecrets } from '../egress/secret-search.ts'
import type { SignInRequest } from './sign-in-write-surface.ts'

/** A proof, and the origin of the page it was made for. */
export interface HeldProof {
  readonly proof: string
  readonly origin: string
}

export class LabIdpProofCustody {
  #held: (HeldProof & { left: boolean }) | null = null

  /** Called before the proof is typed. A browser answers one sign-in page. */
  hold({ proof, origin }: HeldProof): void {
    if (this.#held !== null) throw new Error('This browser had already answered a sign-in page.')
    this.#held = { proof, origin, left: false }
  }

  /** What no address in a message or a log may show. */
  hidden(): readonly string[] {
    return this.#held === null ? [] : [this.#held.proof]
  }

  /**
   * Lets `request` leave (null), or says why it may not. The first one that takes the proof to its origin uses it up.
   * `isSignIn`: the page had not handed the proof over yet, so this may have been the sign-in.
   */
  admit({
    url,
    headers,
    carried,
  }: SignInRequest): { readonly reason: string; readonly isSignIn: boolean } | null {
    const held = this.#held
    if (held === null) return null
    // The address is searched like a text: one with a malformed escape is read as far as it goes, and stops no page of the app.
    const texts = [url.href, ...headers.map(([, value]) => value), ...carried]
    const names = new Map(headers)
    if (searchSecrets('', names, { kind: 'texts', texts }, [held.proof]) !== 'secret') return null
    const { origin, left } = held
    const what = `it carried the proof that Kovo had made for the sign-in page of ${origin}`
    if (url.origin !== origin) return { reason: `${what} alone`, isSignIn: !left }
    if (left) return { reason: `${what}, which had got it already`, isSignIn: false }
    held.left = true
    return null
  }
}
