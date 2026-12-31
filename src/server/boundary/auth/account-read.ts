// Types alone and no import, so the CLI checks its own code against them.

/**
 * What a reader can name next: a page of the app for `--verify-path` (`origin`: its address, when that is not the account's
 * first one), or only where the page asked (`origin + pathname`).
 */
export type AccountRead =
  | { readonly kind: 'page'; readonly path: string; readonly origin?: string }
  | { readonly kind: 'address'; readonly method: string; readonly url: string }
