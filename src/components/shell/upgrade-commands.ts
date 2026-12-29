import { npmProgram } from '../../../packages/cli/src/npm-program.mjs'

const HELP =
  'Run on the machine hosting Kovo. Refreshes the stack files, pulls the pinned images, and keeps your .env and data volumes.'

/**
 * Host-side upgrade commands. Kovo never updates itself from inside the container and never
 * suggests piping a remote script into a shell.
 *
 * The server runs in a Linux container and cannot tell which system hosts it, so `platform` is that of
 * the browser: on almost every install that is the same computer. The help says what to type where it is not.
 */
export const upgradeCommands = (platform: 'win32' | 'other') =>
  [
    {
      id: 'cli',
      label: 'CLI',
      recommended: true,
      command: `${npmProgram({ platform }, 'npx')} @kovo-sh/cli@latest upgrade`,
      help:
        platform === 'win32'
          ? `${HELP} If that machine runs Linux or macOS, type npx without .cmd.`
          : HELP,
    },
    {
      id: 'compose',
      label: 'Docker Compose',
      recommended: false,
      command: 'docker compose up -d --pull always',
      help: 'Run in the directory that holds your docker-compose.yml. Your data volumes are kept.',
    },
  ] as const
