import { npmProgram } from '../../../packages/cli/src/npm-program.mjs'

/** What started this server (`KovoUpdateStatus.install`): the Kovo CLI, or Docker Compose alone. */
export type KovoInstall = 'cli' | 'compose'

/**
 * The one host-side command that updates this install. Kovo never updates itself from inside the container and never
 * suggests piping a remote script into a shell.
 *
 * The server runs in a Linux container and cannot tell which system hosts it, so `platform` is that of
 * the browser: on almost every install that is the same computer. It also cannot tell an installed CLI from one that
 * npx runs, so the help names the npx form (`kovo upgrade --help` draws the same line).
 */
export function upgradeCommand(input: {
  install: KovoInstall
  platform: 'win32' | 'other'
  /** The newest release, with its `v`. */
  latest: string
}): { label: string; command: string; help: string } {
  const { install, platform, latest } = input
  switch (install) {
    case 'compose':
      return {
        label: 'Docker Compose',
        command:
          platform === 'win32'
            ? `$env:KOVO_VERSION='${latest}'; docker compose up -d`
            : `KOVO_VERSION=${latest} docker compose up -d`,
        help: 'Run in the directory that holds your docker-compose.yml. Your data volumes are kept.',
      }
    case 'cli': {
      const npx = `${npmProgram({ platform }, 'npx')} @kovo-sh/cli@latest upgrade`
      return {
        label: 'Kovo CLI',
        command: 'kovo upgrade',
        help:
          'Run on the machine hosting Kovo. It moves the server to the version of your CLI, or names the command that ' +
          `gets a newer CLI first. Your .env and data volumes are kept. Only if you run Kovo with npx: ${npx}`,
      }
    }
  }
}
