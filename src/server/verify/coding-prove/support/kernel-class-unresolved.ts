/** The fail-closed rejection of a call naming no kernel class its settlement evaluates (`layer: verify`, pure). */
import type { ProofScriptInput } from '../../../core/ports/kovo-scan-runtime.ts'
import type { RoundExecutionResult } from '../prove-round-state.ts'
import { rejectedSettlement } from '../prove-terminal-evidence.ts'

/** Fail closed when neither the mode, the oracle name nor a registry mode of the route is a kernel class here; the
 * hint lists the settlement's kernel classes as the valid `--mode` values. */
export const kernelClassUnresolved = (
  input: ProofScriptInput,
  pathTemplate: string | undefined,
  classes: Readonly<Record<string, true>>,
): RoundExecutionResult =>
  rejectedSettlement(
    pathTemplate,
    'kernel_class_unresolved',
    `oracle ${input.oracle} (mode ${input.mode ?? 'unset'}) names no kernel class this settlement evaluates; ` +
      `re-run with --mode ${Object.keys(classes).join('|')}`,
  )
