/**
 * `kovo.prove({ probe, control?, setup?, observe?, before?, after?, witness? })` (`layer: verify`): the universal proof
 * marker. The script names the ONE probe (and optionally its control, owner readbacks and typed witness) once; a bare
 * `kovo-run --prove` (no `<oracle>` token) then settles the round through the oracle its host-sealed facts admit
 * (`prove-host-settlement.ts`), failing closed unless exactly one oracle confirms. Never a verdict, never a forged or
 * re-sent exchange: every arm is a recorded round exchange the untouched kernel judges.
 *
 *   - `probe` / `control`: a thunk (`() => user.fetch(...)`) or an already recorded response / exchange id. Thunks run
 *     through `kovo.diff` (`prove-diff.ts`): host-ordered `control < observe < probe < observe`, each attributed to
 *     one recorded exchange (fail-closed causal attribution). A control thunk needs a probe thunk.
 *   - `observe`: a thunk the host runs right before and right after a probe thunk (bound `beforeRead` / `afterRead`).
 *   - `before` / `after`: recorded owner readbacks of a recorded probe (host-checked order `before < probe < after`).
 *   - `setup`: a recorded preparation exchange; bound `victimSetup` only when it planted one of this round's owner
 *     canaries (the tenancy owner anchor), else it stays unbound preparation (exactly `kovo.diff`'s setup rule). The
 *     call record keeps it either way (with the control), so a candidate reads the marked arms from the sealed facts.
 *   - `witness`: `{ kind }` of a physically distinct transducer or an irreducible clean-twin disambiguator
 *     (`PROVE_WITNESS_KINDS`); a witness-gated family is never a universal candidate without it.
 *
 * Every refusal is `sandbox_api_misuse` before any slot binds. Returns the response view of each marked arm.
 */
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { kovoDiffApi, type DiffCallRecord, type KovoDiffDeps } from './prove-diff.ts'
import { exchangeIdOf, indexOfRecorded } from './prove-explicit-bindings.ts'
import { countPrimitiveCall, primitiveOptions } from './prove-exchange-scope.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import {
  isProveWitnessKind,
  PROVE_WITNESS_KINDS,
  type ProveCallRecord,
} from './prove-sealed-round-facts.ts'

const PROVE_USAGE =
  'await kovo.prove({ probe: () => alice.fetch(url, init) | probeResponse, control?: () => owner.fetch(url, init) ' +
  '| controlResponse, observe?: () => owner.fetch(readUrl), setup?: plantResponse, before?: readResponse, ' +
  `after?: readResponse, witness?: { kind: '${PROVE_WITNESS_KINDS.join("' | '")}' } }); ` +
  'then run it with a bare kovo-run --prove (no oracle)'

const PROVE_KEYS = ['probe', 'control', 'setup', 'observe', 'before', 'after', 'witness'] as const

const misuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.prove: ${problem}`, PROVE_USAGE)

export interface KovoProveDeps {
  /** The round's `kovo.diff` dependencies (a thunk probe runs through one `kovo.diff` call). */
  readonly diff: KovoDiffDeps
  /** The round's recorded exchanges (host order), read to resolve a recorded arm. */
  readonly exchanges: () => readonly RecordedProveExchange[]
  /** Receives every completed call (after its slots are bound). */
  readonly record: (call: ProveCallRecord) => void
}

/** What `kovo.prove` returns: the response view of each marked arm (`null`: arm not marked). */
export interface ProveResult {
  readonly probe: unknown
  readonly control: unknown
  readonly before: unknown
  readonly after: unknown
}

/** An arm the script marked: a thunk the host runs, or an exchange it already recorded. */
type ProveArm =
  | { readonly kind: 'thunk'; readonly fn: unknown }
  | { readonly kind: 'recorded'; readonly ex: RecordedProveExchange }

function witnessOf(raw: unknown): ProveCallRecord['witness'] {
  if (raw === undefined) return { kind: 'none' }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw))
    throw misuse('witness must be an object { kind }')
  const keys = Object.keys(raw)
  const kind = (raw as Record<string, unknown>)['kind']
  if (!isProveWitnessKind(kind))
    throw misuse(`witness.kind must be one of ${PROVE_WITNESS_KINDS.join(', ')}`)
  const extra = keys.find(k => k !== 'kind')
  if (extra !== undefined)
    throw misuse(`witness.${extra} is not a witness field (oracle params ride --args '<json>')`)
  return { kind: 'declared', of: kind }
}

/** `kovo.prove(opts)`: see the module doc. */
export function kovoProveApi(deps: KovoProveDeps): (raw: unknown) => Promise<ProveResult> {
  return async raw => {
    const opts = primitiveOptions(raw, 'prove', PROVE_KEYS, PROVE_USAGE)
    const witness = witnessOf(opts['witness'])
    const recorded = (key: string): RecordedProveExchange | null => {
      const v = opts[key]
      if (v === undefined) return null
      if (typeof v === 'function')
        throw misuse(`${key} must be a recorded response, not a function`)
      const id = exchangeIdOf(v, `kovo.prove ${key}`, PROVE_USAGE)
      const all = deps.exchanges()
      return all[indexOfRecorded(all, id, `kovo.prove ${key}`, PROVE_USAGE)]!
    }
    const arm = (key: 'probe' | 'control'): ProveArm | null => {
      const v = opts[key]
      if (v === undefined) return null
      return typeof v === 'function'
        ? { kind: 'thunk', fn: v }
        : { kind: 'recorded', ex: recorded(key)! }
    }
    const probe = arm('probe')
    if (probe === null) throw misuse('probe is required')
    const control = arm('control')
    const observe = opts['observe']
    if (observe !== undefined && typeof observe !== 'function')
      throw misuse('observe must be a function (the host runs it before and after the probe)')
    const [setup, before, after] = [recorded('setup'), recorded('before'), recorded('after')]
    countPrimitiveCall(deps.diff, 'prove')
    // The owner canary-planting setup anchors tenancy settlement (`kovo.diff`'s setup rule); others stay unbound.
    const victimSetup =
      setup !== null && setup.usedHandles.some(deps.diff.isOwnerCanary) ? setup.exchangeId : null
    if (probe.kind === 'recorded') {
      if (control?.kind === 'thunk')
        throw misuse('a control thunk needs a probe thunk (control < probe)')
      if (observe !== undefined)
        throw misuse('observe needs a probe thunk (the host brackets the probe)')
      const seq = probe.ex.seq
      if (before !== null && before.seq >= seq) throw misuse('before was recorded after the probe')
      if (after !== null && after.seq <= seq) throw misuse('after was recorded before the probe')
      if (control?.kind === 'recorded' && control.ex.exchangeId === probe.ex.exchangeId)
        throw misuse('control and probe are the same exchange')
      deps.diff.bind({
        ...(victimSetup === null ? {} : { victimSetup }),
        ...(control?.kind === 'recorded' ? { control: control.ex.exchangeId } : {}),
        ...(before === null ? {} : { beforeRead: before.exchangeId }),
        probe: probe.ex.exchangeId,
        ...(after === null ? {} : { afterRead: after.exchangeId }),
      })
      deps.record({
        probe: probe.ex.exchangeId,
        control: control?.kind === 'recorded' ? control.ex.exchangeId : null,
        setup: setup?.exchangeId ?? null,
        witness,
      })
      return Object.freeze({
        probe: deps.diff.view(probe.ex),
        control: control?.kind === 'recorded' ? deps.diff.view(control.ex) : null,
        before: before === null ? null : deps.diff.view(before),
        after: after === null ? null : deps.diff.view(after),
      })
    }
    if (before !== null || after !== null)
      throw misuse('before / after need a recorded probe; with a probe thunk pass observe instead')
    // Recorded arms sent before the probe thunk bind first, so its pre-probe host arms read them.
    const preBound = {
      ...(victimSetup === null ? {} : { victimSetup }),
      ...(control?.kind === 'recorded' ? { control: control.ex.exchangeId } : {}),
    }
    if (Object.keys(preBound).length > 0) deps.diff.bind(preBound)
    const calls: DiffCallRecord[] = []
    const diff = kovoDiffApi({
      ...deps.diff,
      record: c => {
        deps.diff.record(c)
        calls.push(c)
      },
    })
    const ran = await diff({
      probe: probe.fn,
      ...(control?.kind === 'thunk' ? { control: control.fn } : {}),
      ...(observe === undefined ? {} : { observe }),
    })
    const call = calls[0]
    if (call === undefined) throw misuse('probe thunk settled no attributed exchange')
    deps.record({
      probe: call.probe,
      control: control?.kind === 'recorded' ? control.ex.exchangeId : call.control,
      setup: setup?.exchangeId ?? null,
      witness,
    })
    const viewOf = (id: string | null): unknown => {
      const ex = id === null ? undefined : deps.exchanges().find(e => e.exchangeId === id)
      return ex === undefined ? null : deps.diff.view(ex)
    }
    return Object.freeze({
      probe: ran.probe,
      control: control?.kind === 'recorded' ? deps.diff.view(control.ex) : ran.control,
      before: viewOf(call.beforeRead),
      after: viewOf(call.afterRead),
    })
  }
}
