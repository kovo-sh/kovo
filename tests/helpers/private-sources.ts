/**
 * Importing this points `KOVO_PRIVATE_SOURCES` at made-up private sources (tests/fixtures/private-sources), here and in
 * every child that inherits the environment: a test that pushes to its own bare origin then runs the real push guard, and
 * never reads the sources of the machine it runs on. Import it before the module that copies `process.env`.
 */
import { join, resolve } from 'node:path'

export const PRIVATE_SOURCES = join(
  resolve(import.meta.dirname, '..', 'fixtures', 'private-sources'),
  'sources.json',
)
process.env.KOVO_PRIVATE_SOURCES = PRIVATE_SOURCES

/** The environment of a host without private sources, for a ticket whose head is made up: git has no commit to read. */
export const withoutPrivateSources = (): NodeJS.ProcessEnv => ({
  ...process.env,
  KOVO_PRIVATE_SOURCES: join(PRIVATE_SOURCES, '..', 'none.json'),
})
