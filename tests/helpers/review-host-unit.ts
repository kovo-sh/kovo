/**
 * `systemctl` PATH shim standing in for the standing consumer's systemd user unit (reviewer-spawn.mts
 * `REVIEW_HOST_UNIT`): the post-merge review child derives its reviewer PATH from that unit's `Environment=PATH`
 * (`consumerUnitEnv`), so every real-process review test answers `systemctl --user show <unit>` hermetically.
 */
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import type { TestContext } from 'node:test'
import { REVIEW_HOST_UNIT } from '../../scripts/lib/reviewer-spawn.mts'

const shQuote = (s: string) => `'${s.replaceAll("'", `'\\''`)}'`

/** Write the `systemctl` shim into `dir`: it reports the unit `loadState` with `Environment=PATH=<unitPath>`. */
function writeUnitShim(dir: string, o: { unitPath: string | null; loadState?: string }): void {
  const env = o.unitPath === null ? '' : `PATH=${o.unitPath}`
  const script = [
    '#!/bin/sh',
    `[ "$1 $2 $3" = ${shQuote(`--user show ${REVIEW_HOST_UNIT}`)} ] || { echo "unexpected systemctl $*" >&2; exit 64; }`,
    `printf 'LoadState=%s\\nEnvironment=%s\\n' ${shQuote(o.loadState ?? 'loaded')} ${shQuote(env)}`,
    '',
  ].join('\n')
  writeFileSync(join(dir, 'systemctl'), script)
  chmodSync(join(dir, 'systemctl'), 0o755)
}

/** Shim dir whose `systemctl` reports the unit `loadState` with `Environment=PATH=<unitPath>` (none when null). */
export function reviewHostUnitShim(
  t: Pick<TestContext, 'after'>,
  o: { unitPath: string | null; loadState?: string },
): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-review-host-unit-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeUnitShim(dir, o)
  return dir
}

/** `env` whose `systemctl` resolves to a shim reporting the unit PATH = `env.PATH` (the review keeps its tools). */
export function withReviewHostUnit<E extends NodeJS.ProcessEnv>(
  t: Pick<TestContext, 'after'>,
  env: E,
): E & { PATH: string } {
  const path = String(env.PATH ?? process.env.PATH)
  return { ...env, PATH: `${reviewHostUnitShim(t, { unitPath: path })}${delimiter}${path}` }
}

/**
 * A provisioned reviewer host: one dir holding the unit's `systemctl` shim and a stub reviewer CLI (`claude`, exit 0)
 * is on the unit PATH itself (as `/usr/bin/systemctl` and `~/.local/bin/claude` are on the real unit's), so a kernel
 * post-review dispatch passes its preflight, and so does a drain re-dispatch from inside the review child.
 */
export function withKernelReviewerHost<E extends NodeJS.ProcessEnv>(
  t: Pick<TestContext, 'after'>,
  env: E,
): E & { PATH: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-reviewer-host-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const unitPath = `${dir}${delimiter}${String(env.PATH ?? process.env.PATH)}`
  writeUnitShim(dir, { unitPath })
  writeFileSync(join(dir, 'claude'), '#!/bin/sh\nexit 0\n')
  chmodSync(join(dir, 'claude'), 0o755)
  return { ...env, PATH: unitPath }
}
