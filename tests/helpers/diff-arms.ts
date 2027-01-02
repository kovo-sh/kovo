/**
 * One differential over the engine every phase block runs on (`runDiffArms`), for unit tests of its attribution, binding
 * and custody rules: `setup? > control? > observe? > probe > observe?`.
 */
import {
  NO_BROWSER_RECEIPT,
  runDiffArms,
  type DiffResult,
  type KovoDiffDeps,
} from '../../src/server/verify/coding-prove/prove-diff.ts'
import type { ScriptCallback } from '../../src/server/verify/coding-prove/prove-exchange-scope.ts'
import {
  newRoundPhaseLedger,
  type RoundPhaseLedger,
} from '../../src/server/verify/coding-prove/prove-phase-ledger.ts'
import { NO_READBACKS } from '../../src/server/verify/coding-prove/prove-phase-runner.ts'

export interface TestArms {
  readonly setup?: ScriptCallback
  readonly observe?: ScriptCallback
  readonly control?: ScriptCallback
  readonly probe: ScriptCallback
}

/** Run `arms` over `deps` on `ledger` (default: one of their own); every arm is one attributed request. */
export const runTestArms = (
  deps: KovoDiffDeps,
  { setup, observe, control, probe }: TestArms,
  ledger: RoundPhaseLedger = newRoundPhaseLedger(),
): Promise<DiffResult> =>
  runDiffArms(deps, ledger, {
    setup: setup ?? null,
    control: control ?? null,
    readbacks: observe === undefined ? NO_READBACKS : { kind: 'observe', observe },
    probe,
    browserReceipt: () => NO_BROWSER_RECEIPT,
  })
