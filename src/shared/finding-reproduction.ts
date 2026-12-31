/**
 * How a reader repeats one finding by hand, as the server reads it from the run's evidence. The CLI's report and fix brief
 * and the dashboard all show these steps. Browser-safe. Every text is finished English and already redacted.
 */
import type { ShownText } from './brands.ts'

/** One thing to do, in order. */
export interface ReproductionStep {
  /** Who does what, and how it differs from an earlier step. */
  readonly text: ShownText
  /** The request as a cURL command. `null`: an earlier step's command again, or something done in a browser. */
  readonly command: ShownText | null
  /** What belongs in each `[redacted]` of the command. */
  readonly fills: readonly ShownText[]
  /** What the app answered, and where the answer shows the finding. */
  readonly look: ShownText
}

export type ReproductionSteps =
  | {
      readonly kind: 'steps'
      /** Each test account the steps use, with its role. */
      readonly accounts: readonly ShownText[]
      readonly steps: readonly ReproductionStep[]
      /** All steps as one commented shell script. */
      readonly script: ShownText
    }
  /** The evidence lacks a step, so the rest would show nothing: `why` says which, in one sentence. */
  | { readonly kind: 'incomplete'; readonly why: string }
  /** The finding cites no recorded request at all; what its replay spec names is all there is. */
  | { readonly kind: 'no_request'; readonly why: string }

export interface FindingReproduction {
  readonly findingId: string
  /** What is wrong and what it means for the app, in plain words. */
  readonly title: ShownText
  /** What the finding is called in its class (`cross-site scripting`); `null`: the class is not known. */
  readonly className: string | null
  /** What the scan itself wrote on the finding, with its test accounts; `null`: nothing beyond the title. */
  readonly note: ShownText | null
  readonly reproduction: ReproductionSteps
}

/** What a reader needs of a finding that Kovo saw live and then judged (Tier 2), beside the row that lists it. */
export interface LiveVerifiedWriteUp {
  readonly assessmentId: string
  /** What is wrong and what it means for the app, in plain words. */
  readonly title: ShownText
  /** `null`: the class is not known. */
  readonly className: string | null
  /** The CWE every export of the row gives (`verify/judged-lead-class.ts`), known class or not. */
  readonly cwe: string
  /** Why the reviewer judged it a fault; `null`: not on record. */
  readonly reason: ShownText | null
  readonly fix: string
  readonly reproduction: ReproductionSteps
}
