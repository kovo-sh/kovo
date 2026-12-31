/** Sends one run command, and tells "your role may not do this" apart from every other failure. */
import { commandRun } from '../../actions.ts'
import type { RunCommand } from '../../domain.ts'

/** The server answered 403; the message is its own sentence for the operator. */
export class PermissionDeniedError extends Error {
  override name = 'PermissionDeniedError'
}

export interface SendOptions {
  /** The caller shows a permission denial next to its control, so `send` raises no toast for it. */
  showsDenialInline: boolean
}

/** TanStack Start keeps only the text of a failed response, so the status is read here, before it is lost. */
const fetchCommand: typeof fetch = async (input, init) => {
  const response = await fetch(input, init)
  if (response.status === 403) throw new PermissionDeniedError(await response.text())
  return response
}

export function postRunCommand(data: RunCommand) {
  return commandRun({ data, fetch: fetchCommand })
}
