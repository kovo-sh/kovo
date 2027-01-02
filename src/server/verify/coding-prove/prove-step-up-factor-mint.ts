/**
 * `kovo.mint('stepUpFactor', { persona, decoy? })` (`layer: verify`): an opaque handle for one step-up code of a persona
 * whose enrolled factor the host vault holds (`factor-custody.ts`). The handle joins the round's secret placeholder
 * registry, never `RoundState.mints`: its code is drawn as the hop carrying it is sent, resolves only at the persona's
 * own login origins, and the round records its label (`[redacted:kovo.factor:<persona>:<validity>]`).
 *
 * The label is a record form a script could type, so no oracle reads it. The valid-vs-decoy contrast of a login-stage
 * `step_up_bypass` (`stepUpFactorTwinOf`) compares the wire with the codes the host drew ({@link issuedFactorCodes}).
 */
import { OWNER_SENDER, type FactorValidity } from '../../boundary/auth/factor-custody.ts'
import { FactorStepSpentError } from './prove-hop-vault-secrets.ts'
import type { HostFactorCodes } from '../inline/step-up-factor-twin.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { mintHandle } from './prove-host-mints-nonauthz.ts'
import type { RoundState } from './prove-round-state.ts'
import { personaIdOf, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { roundSecretCustodyOf } from './prove-secret-placeholders.ts'
import { phaseRemainingMs } from './prove-settlement-clock.ts'

const STEP_UP_FACTOR_USAGE =
  "kovo.mint('stepUpFactor', { persona: owner }) // the valid code; { persona: owner, decoy: true }: a wrong one"

const factorMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.mint("stepUpFactor"): ${problem}`, STEP_UP_FACTOR_USAGE)

function validityOf(decoy: unknown): FactorValidity {
  if (decoy === undefined || decoy === false) return 'derived'
  if (decoy === true) return 'decoy'
  throw factorMisuse('opts.decoy must be a boolean')
}

/** Mint one handle; a persona without a host-held factor is refused (`no_host_factor_atom`), never given a guess. */
export function mintStepUpFactor(
  core: Pick<ProveHostCore, 'onCounter'>,
  state: RoundState,
  opts: Readonly<Record<string, unknown>> | undefined,
): string {
  const unknown = Object.keys(opts ?? {}).find(k => k !== 'persona' && k !== 'decoy')
  if (unknown !== undefined) throw factorMisuse(`unknown option "${unknown}"`)
  const persona = personaIdOf(opts?.['persona'])
  if (typeof persona !== 'string' || persona.trim() === '')
    throw factorMisuse(
      'opts.persona must be the user (or persona id) whose enrolled factor signs the code',
    )
  const validity = validityOf(opts?.['decoy'])
  const custody = roundSecretCustodyOf(state)[0]
  const ask = { validity, sender: OWNER_SENDER, mode: 'peek' } as const
  if (custody === undefined || custody.port.stepUpFactorCode(persona, ask) === null) {
    core.onCounter?.('coding_prove.mint.step_up_factor.no_host_factor_atom')
    throw factorMisuse(
      `no_host_factor_atom: the host vault holds no enrolled TOTP factor for "${persona}"`,
    )
  }
  const handle = mintHandle('')
  custody.placeholders.set(handle, { kind: 'factor', persona, validity, issued: new Set() })
  core.onCounter?.(`coding_prove.mint.step_up_factor.${validity}`)
  return handle
}

/** Every code of `persona`'s factor this round's handles put on the wire. */
export function issuedFactorCodes(
  state: Pick<RoundState, 'secretCustody'>,
  persona: string,
): HostFactorCodes {
  const codes = { decoy: new Set<string>(), derived: new Set<string>() }
  for (const { placeholders } of roundSecretCustodyOf(state))
    for (const entry of placeholders.values())
      if (entry.kind === 'factor' && entry.persona === persona)
        for (const code of entry.issued) codes[entry.validity].add(code)
  return codes
}

/**
 * Run `attempt` (a hop's secret check or draw), waiting out a time step whose code was already sent (a proof's round 2
 * re-runs round 1's script well inside one step). The wait stays inside the running phase's deadline and runs in `pause`,
 * where the caller yields the round's hold; a next step past that deadline rethrows the typed refusal at once.
 */
export async function atUnspentFactorStep<T>(
  core: ProveHostCore,
  state: RoundState,
  signal: AbortSignal,
  attempt: () => T,
  pause: (wait: () => Promise<void>) => Promise<void>,
): Promise<T> {
  for (;;) {
    try {
      return attempt()
    } catch (err) {
      if (!(err instanceof FactorStepSpentError)) throw err
      const remainingMs = phaseRemainingMs(state.clock, signal)
      if (remainingMs !== undefined && err.retryAfterMs >= remainingMs) {
        core.onCounter?.('coding_prove.step_up.factor_step_spent.refused')
        throw err
      }
      core.onCounter?.('coding_prove.step_up.factor_step_spent.waited')
      await pause(() =>
        core.runtime.sleep(err.retryAfterMs, signal).catch(() => {
          throw err
        }),
      )
    }
  }
}
