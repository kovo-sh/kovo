export const LAB_EXT_SERVICE: string
export const LAB_EXT_ALIASES: readonly string[]
export const LAB_OIDC_ISSUER: string
export const LAB_EXT_PIPES: ReadonlyArray<{ readonly socket: string; readonly port: number }>
export const LAB_EXT_DIR: string
export function labExtRunArgs(run: {
  readonly image: string
  readonly name: string
  readonly network: string
  readonly dir: string
  readonly hostArgs: (bind: string) => string[]
  readonly labels: Readonly<Record<string, string>>
}): string[]
