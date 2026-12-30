/**
 * ABN-CORE-DAG-a final jar gap: a pre-login CSRF bootstrap cookie minted inside the `kovo.jar()` and riding the
 * unauthenticated `blockedReadBefore` no longer trips `pre_probe_jar_not_credential_free` (pure wire-set algebra in
 * `prove-auth-jar-atom-algebra.ts`, zero cookie-name wordlists), while a pre-authed jar, a probe minting nothing
 * strictly new, and a foreign (vault) cookie on the elevated read all still fail closed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  firstNonBootstrapAtom,
  sealJarAtomAlgebra,
  type JarCookieTransition,
  type JarWireHop,
} from '../src/server/verify/coding-prove/prove-auth-jar-atom-algebra.ts'

const h = (v: string) => v as WireBindingHmac
const cookie = (name: string, hmac: string): WireCredentialAtom => ({
  carrier: 'cookie',
  name,
  valueHmac: h(hmac),
})
const mint = (name: string, hmac: string): JarCookieTransition => ({
  kind: 'minted',
  name,
  valueHmac: h(hmac),
  path: '/',
})
/** One hop at `/` of host-wide (`Path=/`) cookies. */
const hop = (
  presented: readonly WireCredentialAtom[],
  transitions: readonly JarCookieTransition[] = [],
  vaultReplay = false,
): JarWireHop => ({ requestPath: '/', presented, transitions, vaultReplay })

const csrf = cookie('tok', 'hmac-csrf')
const session = cookie('sid', 'hmac-session')
const bootstrap = hop([], [mint('tok', 'hmac-csrf')])
// loginCheckBefore: refused vault login replay carrying the bootstrap cookie, minting nothing.
const loginCheckBefore = hop([csrf], [], true)

describe('pre-login bootstrap cookie jar algebra', () => {
  it('confirms a CSRF bootstrap cookie riding blockedReadBefore plus a strictly new loginCheckAfter mint', () => {
    const seal = sealJarAtomAlgebra({
      priorHops: [bootstrap, loginCheckBefore],
      before: hop([csrf]),
      ceremony: [hop([csrf], [mint('sid', 'hmac-session')])],
      after: hop([csrf, session]),
    })
    assert.equal(seal.kind, 'attested', seal.kind === 'unattested' ? seal.detail : '')
    assert.ok(seal.kind === 'attested')
    assert.deepEqual(seal.carriedMinted, [session])
  })

  it('still confirms the credential-free jar (no bootstrap atoms at all)', () => {
    const seal = sealJarAtomAlgebra({
      priorHops: [],
      before: hop([]),
      ceremony: [hop([], [mint('sid', 'hmac-session')])],
      after: hop([session]),
    })
    assert.equal(seal.kind, 'attested')
  })

  it('a pre-authed jar (atom minted by a login replay) fails blocked_read_has_session', () => {
    const priorLogin = hop([], [mint('sid', 'hmac-old-session')], true)
    const seal = sealJarAtomAlgebra({
      priorHops: [priorLogin],
      before: hop([cookie('sid', 'hmac-old-session')]),
      ceremony: [hop([cookie('sid', 'hmac-old-session')], [mint('sid', 'hmac-session')])],
      after: hop([session]),
    })
    assert.equal(seal.kind === 'unattested' && seal.reason, 'blocked_read_has_session')
    // An atom never minted inside this jar is not a bootstrap atom either.
    assert.deepEqual(firstNonBootstrapAtom([bootstrap], hop([session])), session)
  })

  it('zero strictly new atom minted by loginCheckAfter fails probe_minted_no_credential', () => {
    const seal = sealJarAtomAlgebra({
      priorHops: [bootstrap, loginCheckBefore],
      before: hop([csrf]),
      ceremony: [hop([csrf], [mint('tok', 'hmac-csrf')])],
      after: hop([csrf]),
    })
    assert.equal(seal.kind === 'unattested' && seal.reason, 'probe_minted_no_credential')
  })

  it('a vault cookie on elevatedReadAfter fails after_carries_non_probe_credential', () => {
    const seal = sealJarAtomAlgebra({
      priorHops: [bootstrap, loginCheckBefore],
      before: hop([csrf]),
      ceremony: [hop([csrf], [mint('sid', 'hmac-session')])],
      after: hop([csrf, session, cookie('vault', 'hmac-vault-persona')]),
    })
    assert.equal(seal.kind === 'unattested' && seal.reason, 'after_carries_non_probe_credential')
  })

  it('a probe atom that never rode blockedReadBefore fails closed', () => {
    const seal = sealJarAtomAlgebra({
      priorHops: [bootstrap],
      before: hop([]),
      ceremony: [hop([csrf], [mint('sid', 'hmac-session')])],
      after: hop([session]),
    })
    assert.equal(seal.kind === 'unattested' && seal.reason, 'pre_probe_jar_not_credential_free')
  })
})
