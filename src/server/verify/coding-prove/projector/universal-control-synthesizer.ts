/**
 * DJBLH W0-D universal control synthesizer (`layer: verify`): the host-owned control arms a `kovo.prove` round needs
 * beside the worker's own thunks, as pure functions of host facts (no wordlist, no route or role-name match).
 *
 *   - `synthesizeAnonControls`: the unauthenticated control arms of a projection. An explicit `anonControl` thunk wins;
 *     otherwise every credential-free host fact other than the probe is an anon control (the host attests the persona,
 *     never the worker).
 */

/** How a projection's anon controls are chosen (the `kovo.prove({ anonControl })` key present or absent). */
export type AnonControlSynthesis =
  | { readonly kind: 'explicit' }
  | { readonly kind: 'unauthenticated_facts' }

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
