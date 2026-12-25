/** Type surface for `dispatch-title-why.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
export interface JobLabels {
  readonly title?: string
  readonly why?: string
}
export declare const LABEL_KEYS: readonly string[]
export declare function normalizeLabels(
  raw: Readonly<Record<string, unknown>>,
  where: string,
  UsageError?: new (message: string) => Error,
): JobLabels
export declare function labelLogFields(labels?: JobLabels): string
export declare function waveTitleLogField(waveTitle: string): string
