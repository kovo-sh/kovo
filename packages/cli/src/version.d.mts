export const CLI_VERSION: string
export function compareVersions(a: string, b: string): -1 | 0 | 1
export function nodeRuntimeLabel(ctx: {
  readonly homedir: string
  readonly nodeExecPath: string
}): string
