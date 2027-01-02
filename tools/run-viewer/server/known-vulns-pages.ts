/** The "Known vulnerabilities" page's part of the server: off unless a folder of answer keys was named and passes its check. */
import { join } from 'node:path'
import type { KnownVulnAnswer, RunRow } from '../shared.ts'
import {
  type AllowedCallers,
  type Caller,
  isListedCaller,
  refuseUnlisted,
  whyKeysDirRefused,
} from './known-vulns-guard.ts'
import {
  type AnswerKeyStore,
  createAnswerKeyStore,
  isSolutionConfirmed,
  type KnownCase,
  keysOf,
} from './known-vulns-keys.ts'
import { say } from '../ui/known-vulns-wording.ts'
import { knownCaseOf, knownVulnExchange, knownVulnsOf } from './known-vulns.ts'
import type { RunRecords } from './run-records.ts'

export interface KnownVulnsOptions {
  /** `--keys-dir`. */
  readonly keysDir: string
  readonly callers: AllowedCallers
}

export const KNOWN_VULNS_SECTION = 'known-vulnerabilities'
/** The checkout or release this file is in. */
const VIEWER_CHECKOUT = join(import.meta.dirname, '../../..')

/** A solution that may be another flaw's is not sent at all. */
function solutionOf(known: KnownCase): KnownVulnAnswer {
  const { solutionMatch, solutionRef, solutionText } = known
  if (!isSolutionConfirmed(known))
    return { note: say('solutionNotConfirmed'), ref: null, text: null }
  const [ref, text] = [solutionRef ?? null, solutionText ?? null]
  if (text === null) return { note: say('noAnswer'), ref, text }
  return { note: solutionMatch === 'unique_route' ? say('solutionLinkedByRoute') : null, ref, text }
}

export class KnownVulnsPages {
  /** Null: the page is off, and its addresses do not exist. */
  private readonly keys: AnswerKeyStore | null = null
  private readonly callers: AllowedCallers = { kind: 'nobody' }

  constructor(options: KnownVulnsOptions | undefined, roots: readonly string[]) {
    if (options === undefined) return
    const { keysDir } = options
    const whyRefused = () => whyKeysDirRefused(keysDir, [...roots, VIEWER_CHECKOUT])
    const refused = whyRefused()
    if (refused !== null) {
      console.error(`Known vulnerabilities are off: ${refused}`)
      return
    }
    if (options.callers.kind === 'nobody')
      console.error(
        'Known vulnerabilities are closed to everyone: --allowed-client-ips-file is not set.',
      )
    this.keys = createAnswerKeyStore(keysDir, whyRefused)
    this.callers = options.callers
    this.keys.current() // so that the log names a key that is not used at the start
  }

  /** Asked before anything is said of a run, or read from it. Null: go on. */
  refusal(caller: Caller): 'off' | Response | null {
    return this.keys === null ? 'off' : refuseUnlisted(this.callers, caller)
  }

  /** Reads nothing of the run, and a key only when it has changed: this is asked whenever a run is opened. */
  hasPageFor(row: RunRow, caller: Caller): boolean {
    if (this.keys === null || keysOf(this.keys.current(), row) === null) return false
    return isListedCaller(this.callers, caller)
  }

  /** `rest`: what follows the section in the address. Null: no such page. Not cleaned yet. */
  answer(run: RunRecords, row: RunRow, rest: readonly string[]): object | null {
    const versions = this.keys && keysOf(this.keys.current(), row)
    if (versions === null) return null
    const [caseId, part, exchangeId, ...more] = rest
    if (caseId === undefined) return knownVulnsOf(run, versions, row.startedAt)
    const found = knownCaseOf(run, versions, caseId)
    if (found === null || more.length > 0) return null
    if (part === 'requests' && exchangeId !== undefined)
      return knownVulnExchange(run, found.cases, caseId, exchangeId)
    if (part !== 'answer' || exchangeId !== undefined) return null
    return solutionOf(found.known)
  }
}
