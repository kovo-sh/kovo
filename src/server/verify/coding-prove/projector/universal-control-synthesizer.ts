/**
 * DJBLH W0-D universal control synthesizer (`layer: verify`): the host-owned control arms a `kovo.prove` round needs
 * beside the worker's own thunks, as pure functions of host facts (no wordlist, no route or role-name match).
 *
 *   - `proveArmSchedule`: the strict host causal order the prove host sends a round in,
 *     `s0 -> [anon + peer] -> s1 -> probe -> s2 -> s3 -> peerOwn`, where `s0..s3` are the DBOP observation points and
 *     the third-tenant peer arms exist only when the lab holds `tenants >= 3` (a two-tenant lab has no peer to ask).
 *   - `synthesizeAnonControls`: the unauthenticated control arms of a projection. An explicit `anonControl` thunk wins;
 *     otherwise every credential-free host fact other than the probe is an anon control (the host attests the persona,
 *     never the worker).
 */

/** One step of a prove round, in host causal (send) order. */
export type ProveArmStep =
  | { readonly kind: 'observation_point'; readonly point: 's0' | 's1' | 's2' | 's3' }
  | { readonly kind: 'anon_control' }
  | { readonly kind: 'peer_control' }
  | { readonly kind: 'probe' }
  | { readonly kind: 'peer_own_readback' }

/** How a projection's anon controls are chosen (the `kovo.prove({ anonControl })` key present or absent). */
export type AnonControlSynthesis =
  | { readonly kind: 'explicit' }
  | { readonly kind: 'unauthenticated_facts' }

const point = (p: 's0' | 's1' | 's2' | 's3'): ProveArmStep => ({
  kind: 'observation_point',
  point: p,
})

/** The strict host causal order of one prove round over a lab holding `tenants` attested tenants. */
export function proveArmSchedule(tenants: number): readonly ProveArmStep[] {
  const peers = Number.isSafeInteger(tenants) && tenants >= 3
  return [
    point('s0'),
    { kind: 'anon_control' },
    ...(peers ? [{ kind: 'peer_control' } as const] : []),
    point('s1'),
    { kind: 'probe' },
    point('s2'),
    point('s3'),
    ...(peers ? [{ kind: 'peer_own_readback' } as const] : []),
  ]
}

/** The `->`-joined schedule label (rendered into the SDK's `kovo.prove` doc). */
export function proveArmScheduleLabel(steps: readonly ProveArmStep[]): string {
  return steps.map(s => (s.kind === 'observation_point' ? s.point : s.kind)).join(' -> ')
}

/** A host fact the synthesizer can read: its id and host-attested persona (`null` = no credential sent). */
interface PersonaFact {
  readonly exchange: { readonly exchangeId: string; readonly actorPersona: string | null }
}

/**
 * The anon control facts of a projection, in host order: the explicitly tagged ones, or every credential-free fact
 * except the probe.
 */
export function synthesizeAnonControls<F extends PersonaFact>(
  facts: readonly F[],
  synthesis: AnonControlSynthesis,
  tagged: readonly F[],
  probe: F,
): readonly F[] {
  switch (synthesis.kind) {
    case 'explicit':
      return tagged
    case 'unauthenticated_facts':
      return facts.filter(f => f !== probe && f.exchange.actorPersona === null)
  }
}
