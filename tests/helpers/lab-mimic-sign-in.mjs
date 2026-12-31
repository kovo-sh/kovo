// A sign-in service Kovo does not have, for the table of `packages/cli/src/lab-sign-in-services.mjs`: the least an entry can be.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { SIGN_IN_SERVICES } from '../../packages/cli/src/lab-sign-in-services.mjs'

const blockOf = repo => JSON.parse(readFileSync(join(repo, '.kovo', 'lab.json'), 'utf8')).mimic

/** @param {'form' | 'sso'} signInVia where its accounts sign in */
const mimicEntry = signInVia => ({
  name: 'mimic',
  label: 'Mimic sign-in',
  product: 'Mimic',
  read: repo => {
    const mimic = blockOf(repo)
    return mimic === undefined
      ? { kind: 'off' }
      : { kind: 'on', block: mimic, written: mimic, host: mimic.host }
  },
  alsoReads: () => [],
  makeKeys: () => {},
  service: 'kovo-mimic',
  ports: [],
  volume: 'kovo-mimic-data',
  download: () => null,
  container: () => ({ before: [], service: {}, volumes: {} }),
  mistake: null,
  program: ['lab-sign-in'],
  settings: ({ host }, { listen }) => ({ host, listen }),
  routes: ({ host }) => [
    { vendor: 'mimic', label: 'Mimic sign-in', host, composeService: 'kovo-mimic' },
  ],
  appFolders: [],
  beside: () => [],
  more: { containers: [], volumes: [] },
  signInVia: () => signInVia,
  accountsAt: 'mimic.accounts',
  accounts: repo => {
    const accounts = blockOf(repo)?.accounts ?? []
    return Array.isArray(accounts)
      ? { kind: 'accounts', accounts }
      : { kind: 'invalid', reason: '.kovo/lab.json mimic.accounts must be a list.' }
  },
  refuses: (_, { services }) =>
    services.web.environment.MIMIC_OPEN === undefined
      ? { kind: 'fine' }
      : { kind: 'refused', services: [], hint: 'web sets MIMIC_OPEN.' },
  events: () => null,
  report: ({ host }) => ({ untested: ['the rest'], note: `Mimic sign-in at ${host}` }),
  warnings: () => [],
})

/** Kovo has that service until the test ends. @param {import('node:test').TestContext} t @param {'form' | 'sso'} signInVia */
export function withMimic(t, signInVia = 'form') {
  const entry = mimicEntry(signInVia)
  SIGN_IN_SERVICES.push(entry)
  t.after(() => SIGN_IN_SERVICES.splice(SIGN_IN_SERVICES.indexOf(entry), 1))
}
