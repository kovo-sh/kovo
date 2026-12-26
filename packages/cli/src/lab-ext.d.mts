export const LAB_EXT_SERVICE: string
export const LAB_EXT_ALIASES: readonly string[]
export const LAB_OIDC_ISSUER: string
export const LAB_EXT_PIPES: ReadonlyArray<{ readonly socket: string; readonly port: number }>
export const LAB_EXT_DIR: string
export function labExtService(plan: {
  readonly image: string
  readonly volume: string
  readonly subpath: string
  readonly signIn: object | null
}): { readonly image: string; readonly init: true }
export function labExtRunArgs(run: {
  readonly image: string
  readonly name: string
  readonly network: string
  readonly dir: string
  readonly hostArgs: (bind: string) => string[]
  readonly labels: Readonly<Record<string, string>>
}): string[]
