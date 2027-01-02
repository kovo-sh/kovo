/**
 * No compose command on the Kovo stack removes orphans. Compose takes every container of the project name for one, and
 * the user can have a project of their own called `kovo`: `kovo setup` once removed its running container that way.
 * `packages/cli/src/stack-guard.mjs` removes the containers of an older Kovo one by one instead.
 *
 * Lab commands may: a lab's project name carries the lab prefix and a hash of the app's folder.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const CLI = 'packages/cli/src'
const FLAG = '--remove-orphans'
const LAB_FILE = /^packages\/cli\/src\/lab-[a-z-]+\.mjs$/

export const invariant: RepoInvariant = {
  id: 'stack-no-remove-orphans',
  description: 'no compose command on the Kovo stack uses --remove-orphans; only lab commands may',
  check: ctx =>
    ctx
      .files(CLI)
      .filter(
        file => file.endsWith('.mjs') && !LAB_FILE.test(file) && ctx.read(file).includes(FLAG),
      )
      .map(
        file =>
          `${file}: ${FLAG} removes containers of the user's own project named like Kovo's; use stack-guard.mjs`,
      ),
  fixtures: {
    clean: {
      [`${CLI}/stack.mjs`]: "await compose(ctx, config, ['up', '-d', '--no-build'])\n",
      [`${CLI}/lab-boot.mjs`]: "await lab(['down', '--remove-orphans'])\n",
    },
    violating: {
      [`${CLI}/stack-upgrade.mjs`]:
        "await compose(ctx, config, ['up', '-d', '--no-build', '--remove-orphans'])\n",
    },
  },
}
