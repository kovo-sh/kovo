/** Type surface for `dispatch-title-why.mjs` consumed by `.mts` modules (extend when a typed caller needs more). */
export interface JobLabels {
  readonly title?: string
  readonly why?: string
}
export declare const LABEL_KEYS: readonly string[]
export declare function normalizeLabels(
  raw: Readonly<Record<string, unknown>> | JobLabels,
  where: string,
  UsageError?: new (message: string) => Error,
): JobLabels
export declare function labelLogFields(labels?: JobLabels): string
export declare function waveTitleLogField(waveTitle: string | undefined): string
export declare function labelArgv(labels?: JobLabels): string[]
export declare function labelsFromEnv(env?: Readonly<Record<string, string | undefined>>): JobLabels
export declare function labelEnvShellLines(
  labels: JobLabels | undefined,
  shellQuote: (value: string) => string,
): string[]
/** A `--dag` manifest file: the raw job list plus its manifest-wide fields. */
export interface DispatchManifest {
  readonly path: string
  readonly list: unknown
  readonly waveTitle: string
  readonly allowDeepDagReason?: string
  readonly signoffOrigin: { readonly originRoom?: unknown; readonly milestoneId?: unknown }
}
export declare function readDispatchManifest(
  file: string,
  opts: {
    readonly cwd: string
    readonly readFile: (path: string) => string
    readonly UsageError: new (message: string) => Error
  },
): DispatchManifest
