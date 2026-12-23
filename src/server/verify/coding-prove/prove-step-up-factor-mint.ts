/**
 * `kovo.mint('stepUpFactor', { persona, decoy? })` (`layer: verify`): an opaque handle for one step-up code of a persona
 * whose enrolled factor the host vault holds (`factor-custody.ts`). The handle joins the round's secret placeholder
 * registry, never `RoundState.mints`: its code is computed when the hop carrying it is prepared, resolves only at the
 * persona's own login origins, and the round records its label (`[redacted:kovo.factor:<persona>:<validity>]`).
 */
import type { FactorValidity } from '../../boundary/auth/factor-custody.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { mintHandle } from './prove-host-mints-nonauthz.ts'
import type { RoundState } from './prove-round-state.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { roundSecretCustodyOf } from './prove-secret-placeholders.ts'

const STEP_UP_FACTOR_USAGE =
  "kovo.mint('stepUpFactor', { persona: owner.id }) // the valid code; { persona: owner.id, decoy: true }: a wrong one"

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
  const persona = opts?.['persona']
  if (typeof persona !== 'string' || persona.trim() === '')
    throw factorMisuse('opts.persona must name the persona whose enrolled factor signs the code')
  const validity = validityOf(opts?.['decoy'])
  const custody = roundSecretCustodyOf(state)[0]
  if (custody === undefined || custody.port.stepUpFactorCode(persona, validity) === null) {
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
