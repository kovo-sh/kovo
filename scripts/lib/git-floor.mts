/**
 * The oldest git a pool node may have. Relative worktree paths (`extensions.relativeWorktrees`) landed in git 2.48; an
 * older git refuses such repositories. Its own file: pool-join.sh reads it on a host without npm packages.
 */
export const GIT_MIN_VERSION = '2.48.0'
