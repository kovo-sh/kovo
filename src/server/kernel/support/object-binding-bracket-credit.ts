/**
 * OB R7-3: the sealed creation bracket (`list_bracket_created`) in CREDIT polarity. A silent owner create (a form POST
 * answered by a redirect or page that names no id) binds no start node on any other leg, so OB R6's bracket replay
 * (`tenancy-graph-binding.ts`, refutation polarity) never runs for it. This module reads the minted id off the bracket
 * itself and hands it to the tenancy canary as its last fallback start node. It credits ONLY when every leg holds:
 *   - claim shape: never a baseline id, a credential-free probe or a same-tenant peer probe (no wire mint to bracket);
 *   - OB-R6 refused-PRG finality: the k2 PRG leg (`prgNodeBinding`) judged the mint `not_prg`; a refused PRG, an
 *     unsealable transcript or a PRG-bound node never falls through to the bracket;
 *   - ONE sealed `bracket_span` on the mint crossing into the kernel as the owner's, with one broker-attested credential
 *     on `L0` / `L1` (`ledgerBracketOrigin`: none or two fail closed);
 *   - the candidate is the ONE value `L1` newly shows over `L0` in every slot role (`bracketFreshId`), never a static
 *     route word (`edit` off `/notes/4820/edit`: a route word names an action, never an object; OB R8), never a
 *     value any prior-run exchange sighted (`priorRunSighted`, veto polarity: a prior-run id is no fresh mint; OB R8),
 *     and linked on `L1` only in the member slot of the mint's own collection (`POST /notes` -> `/notes/<id>`): a new
 *     row linking a pre-existing object elsewhere (`/users/77`, `/folders/9`) is newly LINKED, never MINTED (OB R9);
 *   - `bindCreationBracket` re-proves the bracket on that id (host order, intruding writes, freshness, one new id,
 *     small-integer controls, record bleed) and returns `bracketed`;
 *   - the probe spells the bracketed key in its own address slots, in exactly one spelling, and only in a path slot
 *     of the mint's own collection (`/notes/<id>`, `/api/notes/<id>`): the same value in another collection's slot
 *     (`/users/77`, the prober's own profile) or a query slot is a coincident id, never the minted object (OB R9).
 * Every later tenancy gate (target, canary in probe data, controls, share vetoes, graph refutation) still runs on it.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { EvidenceFactGraph } from '../fact-graph/types.ts'
import { requestPathSegments } from './object-address.ts'
import type { AddressCarrier } from './object-address-planes.ts'
import {
  bindCreationBracket,
  bracketFreshId,
  ledgerBracketOrigin,
  type LedgerBracketCase,
} from './object-binding-bracket.ts'
import { isPrgRouteWord } from './object-binding-controls.ts'
import { resolveScopedAddress } from './object-binding-scope.ts'
import { type BindingExchange, exchangeOf } from './object-binding-types.ts'
import type { VictimClaimShape, VictimNodeCase, VictimNodePort } from './tenancy-graph-binding.ts'
import { prgNodeBinding } from './tenancy-prg-node-binding.ts'
import { factIdsByHostId, sealedRun } from './tenancy-sealed-run.ts'
import type { TenancyCanaryInput } from './tenancy-types.ts'

/**
 * OB R9: probe slot `c` addresses the bracketed id as a member of the mint's own collection: a path slot whose
 * preceding probe segments end with the mint's request path (`POST /notes` -> `/notes/<id>` or `/api/notes/<id>`);
 * another collection's slot (`/users/<id>`), a query slot or a root mint (`POST /`) never does.
 */
function inMintCollection(
  probe: BindingExchange,
  mint: BindingExchange,
  c: AddressCarrier,
): boolean {
  const collection = requestPathSegments(mint.request.target)
  const segments = requestPathSegments(probe.request.target)
  if (c.plane !== 'path' || collection === null || segments === null || collection.length === 0)
    return false
  const head = segments.slice(0, c.index)
  const tail = head.slice(head.length - collection.length)
  return (
    head.length >= collection.length &&
    tail.every((s, i) => s.toLowerCase() === collection[i]!.toLowerCase())
  )
}

/**
 * The id the sealed creation bracket of the node's mint (`c.mintedFactKey`) credits, exactly as the probe spells it
 * (`null`: any leg in the module header fails).
 */
export function bracketCreditedId(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  c: Pick<VictimNodeCase, 'mintedFactKey' | 'pending'>,
  shape: VictimClaimShape,
  port: Pick<VictimNodePort, 'seal' | 'alias'>,
): string | null {
  const { mintedFactKey: mintKey, pending } = c
  const { seal, alias } = port
  const sealedLedger = input.bindingLedger
  if (shape.isBaseline || shape.unauth || shape.peer || sealedLedger === undefined) return null
  if (prgNodeBinding(graph, input, mintKey, seal).kind !== 'not_prg') return null
  const run = sealedRun(graph, input, mintKey, pending, seal)
  if (run === null) return null
  const hostIds = factIdsByHostId(run.pool)
  const k: LedgerBracketCase = {
    ledger: run.ledger,
    owner: run.owner,
    bindingLedger: { kind: 'sealed', ledger: sealedLedger },
    refOf: id => {
      const fact = hostIds.get(id)
      return fact === undefined || fact === null ? null : run.refOf(fact)
    },
  }
  const span = ledgerBracketOrigin(k, run.mintRow, null)
  const l0 = span && exchangeOf(run.ledger, span.listBefore)
  const mint = span && exchangeOf(run.ledger, span.mintRef)
  const l1 = span && exchangeOf(run.ledger, span.listAfter)
  const key = span && l0 && mint && l1 ? bracketFreshId(run.view, l0, mint, l1) : null
  if (span === null || key === null || isPrgRouteWord(key) || alias.priorRunSighted(input, key))
    return null
  const proof = bindCreationBracket({
    view: run.view,
    ledger: run.ledger,
    probe: run.probeRow,
    owner: run.owner,
    canary: input.victimCanary,
    origin: { ...span, mintedId: key },
  })
  if (proof.kind !== 'bracketed') return null
  const at = resolveScopedAddress(run.probeRow.request, proof.key, [])
  const spelled = new Set(
    at.kind === 'scoped'
      ? at.slots.flatMap(s =>
          s.folded === proof.key && inMintCollection(run.probeRow, proof.mint, s.carrier)
            ? [s.exact]
            : [],
        )
      : [],
  )
  const [raw] = spelled
  return spelled.size === 1 ? raw! : null
}
