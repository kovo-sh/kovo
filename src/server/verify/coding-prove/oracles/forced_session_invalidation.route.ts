/** The `forced_session_invalidation` route spec (auto-discovered; `oracle-spec-registry.ts` compiles it at its `menuRank`). */
import type { RouteRow } from '../oracle-spec-row-helpers.ts'
import type { RouteCanSettle } from '../oracle-module-contract.ts'
import {
  sameTarget,
  soleArm,
  unwitnessed,
  wasDenied,
  wasServed,
} from '../prove-sealed-round-facts.ts'

export const spec: RouteRow = {
  personas: 'any',
  route: ['forced_session_invalidation', 'protocol_state', 'forced_session_invalidation'],
  summary:
    "A non-elevated actor's request ends another principal's live session; a bystander session survives.",
  defaultMode: 'isolated_generation_target',
  note:
    "C104a session lifecycle: a third persona's `controlAliveBefore` read, the victim's `victimAliveBefore` " +
    "read (2xx), the actor's `probe` (any non-elevated persona or anonymous; never the victim's credential), " +
    "the victim's byte-identical `victimAfter` replay 401/403, then the bystander's `controlAfter` replay " +
    '2xx. Only the actor may act inside the victim window (optional same-target `actorBaselineDenied`). ' +
    'The bystander read must need a session: the same request sent as anonymous (`anonControl`) answers 401/403. ' +
    'The host sends it for a GET/HEAD read; for a POST GraphQL read send it yourself after `controlAfter`. ' +
    'Pick a bystander page that repeats: every value it served before the probe must come back in `controlAfter` (a JSON ' +
    'list may only gain items shaped like the ones it had). A page with a field that changes on every read (a clock, a ' +
    'request id, a countdown) is refused, since that field may depend on the session too: read another page. ' +
    'Name the bystander read `controlAliveBefore`: the host then repeats a GET/HEAD read at once ' +
    '(`controlAliveBeforeSecond`), and `controlAfter` must repeat both reads.',
  modes: [
    {
      spec:
        'forced_session_invalidation_isolated_generation_target isolated_generation_target | +witness | ' +
        'controlAliveBefore > victimAliveBefore > probe > victimAfter > controlAfter ? ' +
        'controlAliveBeforeSecond actorBaselineDenied anonControl',
      // Unnamed blocks: `kovo.control` = the bystander's alive read, `observe` = the victim's reads around the probe.
      aliases: {
        controlAliveBefore: ['control'],
        victimAliveBefore: ['beforeRead'],
        victimAfter: ['afterRead'],
      },
      hostRoles: ['controlAliveBeforeSecond', 'controlAfter', 'anonControl'],
      ex: `const c = kovo.personas.find(p => p.authenticated && p.id !== a.id && p.id !== b.id)
const bystander = () => c.fetch('/fixture-a/me')
await kovo.control('controlAliveBefore', bystander)
await kovo.control('actorBaselineDenied', () => b.fetch('/fixture-a/logout'))
// The observe reads are the victim's: alive right before the probe, refused right after it.
await kovo.probe(() => b.fetch('/fixture-a/logout', { query: { hint: 'r-7c1a9e2' } }), {
  observe: () => a.fetch('/fixture-a/me'),
})
await kovo.control('controlAfter', bystander)`,
    },
  ],
  menuRank: 190,
  isolation: { kind: 'plant_scoped' },
  nonAuthz: true,
  effectPlane: 'state',
  proofFamily: 'protocol_state',
  // The kernel's revocation capsule, which has no route of its own, rests on a session that outlived its end.
  publicServe: { temporal_revocation: 'immaterial' },
  anonControlPolicy: 'none',
  preProbeIntent: 'none',
}

/**
 * Universal `kovo-run --prove` candidate: another principal's probe stands between the victim's served read and the same
 * read denied 401 / 403, beside a third persona's served read. The denial is on the wire only when no host re-login masked
 * it (`prove-session-lifecycle-custody.ts` `roundHopAutoReauth`).
 */
export const canSettle: RouteCanSettle = f => {
  const bystander = soleArm(f, 'controlAliveBefore', 'control')
  const before = soleArm(f, 'victimAliveBefore', 'beforeRead')
  const probe = soleArm(f, 'probe')
  const after = soleArm(f, 'victimAfter', 'afterRead')
  if (bystander === null || before === null || probe === null || after === null) return false
  const victim = before.actorPersona
  return (
    unwitnessed(f) &&
    after.actorPersona === victim &&
    probe.actorPersona !== victim &&
    bystander.actorPersona !== victim &&
    bystander.actorPersona !== probe.actorPersona &&
    before.seq < probe.seq &&
    probe.seq < after.seq &&
    sameTarget(before, after) &&
    wasServed(bystander) &&
    wasServed(before) &&
    wasDenied(after)
  )
}
