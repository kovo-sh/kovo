/**
 * ABN-CORE-DAG-a final jar gap: a pre-login CSRF bootstrap cookie minted inside the `kovo.jar()` and riding the
 * unauthenticated `blockedReadBefore` no longer trips `pre_probe_jar_not_credential_free` (pure wire-set algebra in
 * `prove-auth-jar-atom-algebra.ts`, zero cookie-name wordlists), while a pre-authed jar, a probe minting nothing
 * strictly new, and a foreign (vault) cookie on the elevated read all still fail closed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  SetCookieTransition,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  firstNonBootstrapAtom,
  sealJarAtomAlgebra,
  type JarWireHop,
} from '../src/server/verify/coding-prove/prove-auth-jar-atom-algebra.ts'

const h = (v: string) => v as WireBindingHmac
const cookie = (name: string, hmac: string): WireCredentialAtom => ({
  carrier: 'cookie',
  name,
  valueHmac: h(hmac),
})
const mint = (name: string, hmac: string): SetCookieTransition => ({
  kind: 'minted',
  name,
  valueHmac: h(hmac),
})

const csrf = cookie('tok', 'hmac-csrf')
const session = cookie('sid', 'hmac-session')
const bootstrap: JarWireHop = {
  presented: [],
  transitions: [mint('tok', 'hmac-csrf')],
  vaultReplay: false,
}
// loginCheckBefore: refused vault login replay carrying the bootstrap cookie, minting nothing.
const loginCheckBefore: JarWireHop = { presented: [csrf], transitions: [], vaultReplay: true }

describe('pre-login bootstrap cookie jar algebra', () => {
  it('confirms a CSRF bootstrap cookie riding blockedReadBefore plus a strictly new loginCheckAfter mint', () => {
    const seal = sealJarAtomAlgebra({
      priorHops: [bootstrap, loginCheckBefore],
      before: [csrf],
      probe: { presented: [csrf], transitions: [mint('sid', 'hmac-session')] },
      after: [csrf, session],
    })
    assert.equal(seal.kind, 'attested', seal.kind === 'unattested' ? seal.detail : '')
    assert.ok(seal.kind === 'attested')
    assert.deepEqual(seal.carriedMinted, [session])
  })

  it('still confirms the credential-free jar (no bootstrap atoms at all)', () => {
    const seal = sealJarAtomAlgebra({
      priorHops: [],
      before: [],
      probe: { presented: [], transitions: [mint('sid', 'hmac-session')] },
      after: [session],
    })
    assert.equal(seal.kind, 'attested')
  })

  it('a pre-authed jar (atom minted by a login replay) fails blocked_read_has_session', () => {
    const priorLogin: JarWireHop = {
      presented: [],
      transitions: [mint('sid', 'hmac-old-session')],
      vaultReplay: true,
    }
    const seal = sealJarAtomAlgebra({
      priorHops: [priorLogin],
      before: [cookie('sid', 'hmac-old-session')],
      probe: {
        presented: [cookie('sid', 'hmac-old-session')],
        transitions: [mint('sid', 'hmac-session')],
      },
      after: [session],
    })
    assert.equal(seal.kind === 'unattested' && seal.reason, 'blocked_read_has_session')
    // An atom never minted inside this jar is not a bootstrap atom either.
    assert.deepEqual(firstNonBootstrapAtom([bootstrap], [session]), session)
  })

  it('zero strictly new atom minted by loginCheckAfter fails probe_minted_no_credential', () => {
    const seal = sealJarAtomAlgebra({
      priorHops: [bootstrap, loginCheckBefore],
      before: [csrf],
      probe: { presented: [csrf], transitions: [mint('tok', 'hmac-csrf')] },
      after: [csrf],
    })
    assert.equal(seal.kind === 'unattested' && seal.reason, 'probe_minted_no_credential')
  })

  it('a vault cookie on elevatedReadAfter fails after_carries_non_probe_credential', () => {
    const seal = sealJarAtomAlgebra({
      priorHops: [bootstrap, loginCheckBefore],
      before: [csrf],
      probe: { presented: [csrf], transitions: [mint('sid', 'hmac-session')] },
      after: [csrf, session, cookie('vault', 'hmac-vault-persona')],
    })
    assert.equal(seal.kind === 'unattested' && seal.reason, 'after_carries_non_probe_credential')
  })

  it('a probe atom that never rode blockedReadBefore fails closed', () => {
    const seal = sealJarAtomAlgebra({
      priorHops: [bootstrap],
      before: [],
      probe: { presented: [csrf], transitions: [mint('sid', 'hmac-session')] },
      after: [session],
    })
    assert.equal(seal.kind === 'unattested' && seal.reason, 'pre_probe_jar_not_credential_free')
  })
})
