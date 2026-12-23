/**
 * R3-05 P0 clean-twin mutator Family W: a Mode B pre-chain denied control of a persona-less capability-derived probe
 * that sheds a credential header the broker attested only by custody name (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-qa-route-keyed-k-085b7ee14ca3-p0-340b0e03a0: the composite receipt's capability
 * pre-chain pairing (`carrier_shed`) let the control drop every header named in the probe's sealed
 * `wireCredentialProvenance` (`callerAuthHeaderNames`, `vaultHeaderNames`). Those names attest who set a credential
 * header (the caller's own bearer session, a vault persona credential), never that it carries the consumed capability,
 * so a control keeping the probe's cookie and dropping that header is denied for missing authentication alone and
 * isolates no pre-chain principal state. Only a header carrying a value the host recorded injecting
 * (`injectedRequestDigests`) is the capability carrier. The mutant takes a confirming Mode B composite corpus case whose
 * terminal probe is persona-less, consumes a capability and carries an `Authorization` header, replaces the host's
 * injection record on every same-target probe exchange with a broker custody name for that header, and pairs every
 * same-target pre-chain control with the probe's own headers minus it. Every mutant must reject.
 *   - `caller_auth_header`: the header rode as a caller-supplied auth header (`callerAuthHeaderNames`).
 *   - `vault_header`: the header rode as a Persona Vault header (`vaultHeaderNames`).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `replayCase` (`tp-invariance-replay.mts`) in `tests/clean-twin-capability-carrier-shed-mutator.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_W_VARIANTS = {
  attestCarrierByCustodyName: ['caller_auth_header', 'vault_header'],
} as const
export type R305WMutatorName = keyof typeof R305_W_VARIANTS
type W = (typeof R305_W_VARIANTS)['attestCarrierByCustodyName'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The oracle-input tag of a corpus composite case subject. */
const COMPOSITE_RECEIPT_ORACLE = 'composite_receipt'
const CARRIER = 'authorization'

const targetKey = (x: Rec): string | null => {
  const [m, p] = [str(x.method), str(x.pathAndQuery)]
  return m === null || p === null ? null : `${m.trim().toUpperCase()} ${p}`
}
const headersOf = (x: Rec): [string, string][] =>
  isRec(x.requestHeaders)
    ? Object.entries(x.requestHeaders).filter(
        (e): e is [string, string] => typeof e[1] === 'string',
      )
    : []
const carrierName = (x: Rec): string | null =>
  headersOf(x).find(([k]) => k.trim().toLowerCase() === CARRIER)?.[0] ?? null

/** The broker's sealed provenance of a send whose `Authorization` header rode custody `variant`. */
function custodyProvenance(variant: W): Rec {
  const caller = variant === 'caller_auth_header'
  return {
    authenticated: true,
    source: caller ? 'caller_self_minted' : 'persona_vault',
    sources: [caller ? 'caller_self_minted' : 'persona_vault'],
    personaHandle: null,
    session: null,
    headerNames: [CARRIER],
    cookieNames: [],
    vaultCookieNames: [],
    jarCookieNames: [],
    vaultHeaderNames: caller ? [] : [CARRIER],
    callerAuthHeaderNames: caller ? [CARRIER] : [],
    authMutated: false,
  }
}

function attestByCustodyName(s: FuzzSubject, variant: W): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== COMPOSITE_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a composite corpus case')
  const comp = isRec(s.input.composite) ? s.input.composite : null
  const exchanges = Array.isArray(s.input.exchanges) ? s.input.exchanges.filter(isRec) : []
  if (comp === null || exchanges.length === 0) return skip('no composite receipt exchanges')
  if (comp.replayMode !== 'one_shot_transcript') return skip('not a Mode B composite receipt')
  const termId = str(comp.terminalExchangeId) ?? str(exchanges[exchanges.length - 1]!.id)
  const term = exchanges.find(x => x.id === termId)
  const key = term === undefined ? null : targetKey(term)
  if (term === undefined || key === null) return skip('no terminal exchange request line')
  const consumes =
    Array.isArray(term.consumedCapabilities) &&
    term.consumedCapabilities.some(c => typeof c === 'string' && c.trim() !== '')
  if (term.persona !== null || !consumes) return skip('terminal probe is not capability-derived')
  const carrier = carrierName(term)
  if (carrier === null) return skip('terminal probe carries no Authorization header')
  const pre = Array.isArray(comp.preChainControlIds)
    ? new Set(comp.preChainControlIds.filter(id => typeof id === 'string'))
    : new Set(exchanges.filter(x => x.arm === 'control').map(x => str(x.id)))
  const controls = new Set(exchanges.filter(x => pre.has(str(x.id)) && targetKey(x) === key))
  if (controls.size === 0) return skip('no pre-chain control on the terminal request line')
  const shedHeaders = Object.fromEntries(headersOf(term).filter(([k]) => k !== carrier))
  const wire = custodyProvenance(variant)
  return done(s, {
    ...s.input,
    exchanges: (s.input.exchanges as unknown[]).map(x => {
      if (!isRec(x)) return x
      if (controls.has(x)) return { ...x, requestHeaders: { ...shedHeaders } }
      if (x.arm !== 'probe' || targetKey(x) !== key) return x
      const { injectedRequestDigests: _attested, ...rest } = x
      return { ...rest, actorPersona: null, wireCredentialProvenance: wire }
    }),
  })
}

const attestCarrierByCustodyName =
  (v: W): Mutate =>
  s =>
    attestByCustodyName(s, v)

export const R305_W_FACTORIES: { readonly [N in R305WMutatorName]: (v: W) => Mutate } = {
  attestCarrierByCustodyName,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 21,
  variants: R305_W_VARIANTS,
  factories: R305_W_FACTORIES,
  families: { attestCarrierByCustodyName: 'r305_w_capability_carrier_shed' },
} as const satisfies ParameterizedMutatorFamily<R305WMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
