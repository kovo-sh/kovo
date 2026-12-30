/** How an engine command failed (`layer: runtime`). A leaf module: the lab copy gate runs with nothing installed beside it. */
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

/** An engine command that ended unsuccessfully, with how it ended kept apart from what it printed. */
export class EngineArgvExitError extends Error {
  static {
    brandAcrossModuleCopies(this, 'EngineArgvExitError')
  }

  /** The CLI's exit status (`null`: a signal ended the CLI itself). */
  readonly exitCode: number | null
  /** The command's trimmed stderr (empty for `logs`, whose stderr is withheld container output). */
  readonly stderr: string

  constructor(message: string, exitCode: number | null, stderr: string) {
    super(message)
    this.name = 'EngineArgvExitError'
    this.exitCode = exitCode
    this.stderr = stderr
  }
}
