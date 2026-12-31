/**
 * The project's own addresses that a run may not ask: its first-party candidates nobody approved for it (a lab's gateway beside
 * the app, say). A refusal there looks like any other one, so an agent would take the address for missing; the text here
 * tells "not covered" from "not there". It changes no decision: scope stays what was approved.
 */

/** A run's inventory and what of it was approved (`Run`). */
export interface RunInventory {
  readonly candidates: readonly {
    readonly id: string
    readonly origin: string
    readonly thirdParty: boolean
  }[]
  readonly approved: readonly string[]
}

/** The first-party addresses of the project that this run does not cover, as origins. */
export const uncoveredOriginsOf = ({ candidates, approved }: RunInventory): readonly string[] =>
  candidates
    .filter(({ id, thirdParty }) => !thirdParty && !approved.includes(id))
    .flatMap(({ origin }) => (URL.canParse(origin) ? [new URL(origin).origin] : []))

/** What a refusal of `origin` says besides, when the project has that address; else nothing. */
export const uncoveredNote = (origin: string, uncovered: ReadonlySet<string>): string =>
  uncovered.has(origin)
    ? `. ${origin} is an address of this project, but this run does not cover it. Nothing was sent, so this does not say ` +
      'whether anything is there: report it as not covered, not as missing'
    : ''
