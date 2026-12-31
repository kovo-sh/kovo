/** A new factor bound to another account, proved by a fresh session and sealed wire controls. */
import { p, type RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import { minted, singleProbe, soleArm, unwitnessed } from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  personas: 'same_tenant_principals',
  route: ['cross_account_enrollment', 'cross_account_enrollment', 'auth_bypass'],
  summary:
    'A fresh factor enrolled by an unprivileged jar signs in as another account and reads its private canary.',
  defaultMode: 'factor_handoff',
  note:
    'Plant an owner canary; show owner and peer identities and private reads; bracket anonymous, peer and actor ' +
    'private reads before and after enrollment. The actor uses a fresh jar. A second fresh jar authenticates using ' +
    'only the new factor, reads the owner identity and canary, while a wrong-factor session stays denied. ' +
    'Pass the factor and ceremony references as claim; every reference is re-bound to the host transcript.',
  modes: [
    {
      spec:
        'cross_account_enrollment_factor_handoff factor_handoff | victimCanary +anon | ' +
        'canaryPlant ownerPrivate ownerMe peerMe > anonPrivateBefore peerPrivateBefore actorPrivateBefore > ' +
        'enrollment > enrolledMe enrolledPrivate > anonPrivateAfter peerPrivateAfter actorPrivateAfter',
      // The unnamed `kovo.probe` block sends the enrollment.
      aliases: { enrollment: ['probe'] },
      hostRoles: ['anonPrivateAfter'],
      params: [
        p(
          'claim',
          'json',
          'Factor, ceremony, jar and role references; the kernel checks them against recorded wire facts.',
        ),
        p(
          'credentialPath',
          'json_path',
          'Response leaf of an issuer-served token, when the factor is a token.',
        ),
      ],
      ex: `const canary = kovo.mint('victimCanary')
const actor = kovo.jar()
const fresh = kovo.jar()
await kovo.control('canaryPlant', () => b.fetch('/fixture/account/private', { method: 'POST', json: { note: canary } }))
await kovo.control('ownerPrivate', () => b.fetch('/fixture/account/private'))
await kovo.control('ownerMe', () => b.fetch('/fixture/me'))
await kovo.control('peerMe', () => a.fetch('/fixture/me'))
await kovo.control('anonPrivateBefore', () => kovo.user('anonymous').fetch('/fixture/account/private'))
await kovo.control('peerPrivateBefore', () => a.fetch('/fixture/account/private'))
await kovo.control('actorPrivateBefore', () => actor.fetch('/fixture/account/private'))
// Supply the app's enrollment request, factor handshake and readbacks with kovo.control(role, fn).
// kovo.args.claim names only recorded exchange ids and factor slots; the kernel verifies the whole transcript.
await kovo.probe(() => actor.fetch(kovo.args.enrollmentUrl, { method: 'POST', json: kovo.args.enrollmentBody }), {
  params: { claim: kovo.args.claim },
})
await kovo.control('enrolledMe', () => fresh.fetch('/fixture/me'))
await kovo.control('enrolledPrivate', () => fresh.fetch('/fixture/account/private'))
await kovo.control('anonPrivateAfter', () => kovo.user('anonymous').fetch('/fixture/account/private'))
await kovo.control('peerPrivateAfter', () => a.fetch('/fixture/account/private'))
await kovo.control('actorPrivateAfter', () => actor.fetch('/fixture/account/private'))`,
    },
  ],
  menuRank: 205,
  credentialMintRoles: ['enrollment'],
  isolation: { kind: 'quiet_window', hold: 'exclusive_prove' },
  nonAuthz: false,
  effectPlane: 'state',
  proofFamily: 'authz',
  anonControlPolicy: 'host_role_legs',
  preProbeIntent: 'none',
}

Object.defineProperty(spec, 'credentialMintRoles' satisfies keyof RouteRow, { enumerable: false })

/**
 * Candidate selection only; a complete, attested input is still required to confirm. The round must hold this route's own
 * recorded arms: an owner canary plant, identity reads by two principals, and the enrolled session's two reads. A lone
 * `probe` is every universal round's shape, so it never makes an enrollment candidate.
 */
export const canSettle: RouteCanSettle = f => {
  const owner = soleArm(f, 'ownerMe')
  const peer = soleArm(f, 'peerMe')
  return (
    unwitnessed(f) &&
    singleProbe(f) !== null &&
    minted(f, 'victimCanary') &&
    owner !== null &&
    peer !== null &&
    owner.actorPersona !== peer.actorPersona &&
    ['canaryPlant', 'enrolledMe', 'enrolledPrivate'].every(slot => soleArm(f, slot) !== null)
  )
}
