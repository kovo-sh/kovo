/**
 * Group W: the token Google's server libraries make themselves. They sign it with the service account's key and send it as it is, in
 * place of an access token. Each is asked at a document no rule allows, by REST and (`facts`) in the libraries' own form.
 */
import { generateKeyPairSync } from 'node:crypto'
import type { KeyObject } from 'node:crypto'
import type { Lab } from './lab.ts'
import { signJwt } from './values.ts'

const PATH = 'kc_elsewhere/w'
const FIRESTORE = 'https://firestore.googleapis.com/'
const SCOPE = ['cloud-platform', 'datastore']
  .map(name => `https://www.googleapis.com/auth/${name}`)
  .join(' ')

export async function selfSignedQuestions(
  lab: Lab,
  asks: (group: string) => boolean,
): Promise<void> {
  if (!asks('W')) return
  const { q, seed, get, grpc, messages, place } = lab
  const { email, key, keyId } = place.serviceAccount
  await seed({ [PATH]: { a: 1 } })

  /** A token from `from` seconds from now on, for `seconds`. */
  const token = (claims: object, from = 0, seconds = 3600, by: KeyObject | string = key) => {
    const iat = place.now() + from
    const about = { iss: email, sub: email, ...claims, iat, exp: iat + seconds }
    return signJwt(about, by, keyId === undefined ? {} : { kid: keyId })
  }
  const ask = (id: string, question: string, make: () => string) =>
    q(id, question, async () => {
      const own = make()
      const { facts } = await grpc(messages.get(PATH), own)
      return { ...(await get(own, PATH)), fields: false, facts }
    })
  await ask('W01', 'With a scope and no address, as the libraries make it', () =>
    token({ scope: SCOPE }),
  )
  await ask('W02', 'With the address of Firestore and no scope, as the libraries make it', () =>
    token({ aud: FIRESTORE }),
  )
  await ask('W03', 'With a scope, run out an hour ago', () => token({ scope: SCOPE }, -7200))
  await ask('W04', 'With an address, run out an hour ago', () => token({ aud: FIRESTORE }, -7200))
  await ask('W05', 'With a scope, for two hours', () => token({ scope: SCOPE }, 0, 7200))
  await ask('W06', 'With an address, for two hours', () => token({ aud: FIRESTORE }, 0, 7200))
  await ask('W07', "With another service's address", () =>
    token({ aud: 'https://storage.googleapis.com/' }),
  )
  await ask('W08', 'With a scope, signed with another key', () => {
    const other = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey
    return token({ scope: SCOPE }, 0, 3600, other)
  })
  await ask('W09', 'With an address, signed with another key', () => {
    const other = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey
    return token({ aud: FIRESTORE }, 0, 3600, other)
  })
  await ask('W10', 'Without a scope and without an address', () => token({}))
}
