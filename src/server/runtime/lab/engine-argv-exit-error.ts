/** How an engine command failed (`layer: runtime`). A leaf module: the lab copy gate runs with nothing installed beside it. */
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

/** How an engine command failed; `message` names the command and says why. */
export type EngineArgvFailure =
  | {
      readonly kind: 'exited'
      /** Never 0. */
      readonly code: number
      /** The command's trimmed stderr (empty for `logs`, whose stderr is withheld container output). */
      readonly stderr: string
      readonly message: string
    }
  /** A signal ended the CLI itself: the command gave no answer, whatever it printed before. */
  | { readonly kind: 'killed'; readonly message: string }

/** What a {@link EngineArgvFailure} is thrown as, for the many callers that only pass it on. */
export const engineArgvError = (failure: EngineArgvFailure): EngineArgvExitError =>
  failure.kind === 'exited'
    ? new EngineArgvExitError(failure.message, failure.code, failure.stderr)
    : new EngineArgvExitError(failure.message, null, '')

/** An engine command that ended unsuccessfully, with how it ended kept apart from what it printed. */
export class EngineArgvExitError extends Error {
  static {
    brandAcrossModuleCopies(this, 'EngineArgvExitError')
  }

  /** The CLI's exit status (`null`: a signal ended the CLI itself). */
  readonly exitCode: number | null
  /** The command's trimmed stderr (empty for `logs`, and when a signal ended the CLI). */
  readonly stderr: string

  constructor(message: string, exitCode: number | null, stderr: string) {
    super(message)
    this.name = 'EngineArgvExitError'
    this.exitCode = exitCode
    this.stderr = stderr
  }
}
