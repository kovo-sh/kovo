/** The code files the changed-files oxfmt gate checks and formats (check-oxfmt-changed.mjs); pool-oxfmt.mts reads the same rule. */
const ELIGIBLE_RE = /^(?:src|scripts|worker|tests)\/(?!.*node_modules\/).*\.(?:[mc]?[jt]s|tsx)$/
const EXCLUDED_RE = /^(?:tests\/parity\/corpus|tests\/sim\/cassettes)\//

export const isEligible = (path: string): boolean =>
  ELIGIBLE_RE.test(path) && !EXCLUDED_RE.test(path)
