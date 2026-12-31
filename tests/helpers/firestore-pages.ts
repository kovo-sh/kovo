/**
 * Pages of an app in Chromium with the unchanged `firebase` library, of today and of version 8: they sign in, listen, read and change.
 * The page and the library come from this test, and every request to Google's addresses goes to the lab.
 */
import type { TestContext } from 'node:test'
import { chromium, type Page } from 'playwright-core'

export const LIBRARIES = { new: '13.5.1', old: '8.10.1' } as const
export type Library = keyof typeof LIBRARIES
/** The browser files of both versions, as npm has them. */
export type LibraryFiles = Readonly<Record<`${Library}/${'app' | 'auth' | 'firestore'}`, string>>

/**
 * Chromium's own word for a request that it dropped because a network interface of this computer came or went, as when other tests start
 * and stop containers. Kovo's sign-in browser goes by the same word (`sign-in-network-change.ts`).
 */
const NETWORK_CHANGED = 'net::ERR_NETWORK_CHANGED'
const APP = 'https://app-a.example.test'
const COMMON = `
  const seen = []
  const told = (what, data) => { seen.push(what + ' ' + JSON.stringify(data ?? null)) }
  const failed = error => { told('refused', error.code) }`
const pageOf = (library: Library, config: string): string =>
  library === 'new'
    ? `<script type="importmap">{"imports":{
        "https://www.gstatic.com/firebasejs/${LIBRARIES.new}/firebase-app.js":"/new/app"}}</script>
      <script type="module">${COMMON}
      import { initializeApp } from '/new/app'
      import { getAuth, signInWithEmailAndPassword } from '/new/auth'
      import { collection, doc, getDoc, getDocs, getFirestore, onSnapshot, query, updateDoc, where } from '/new/firestore'
      const app = initializeApp(${config})
      const db = getFirestore(app)
      const mine = uid => query(collection(db, 'kc_notes'), where('owner', '==', uid))
      window.app = {
        seen, failed,
        signIn: (email, password) => signInWithEmailAndPassword(getAuth(app), email, password).then(() => null),
        watch: path => void onSnapshot(doc(db, path), got => told(path, got.data()), failed),
        read: async path => (await getDoc(doc(db, path))).data(),
        list: async uid => (await getDocs(mine(uid))).docs.map(one => one.id),
        change: (path, data) => updateDoc(doc(db, path), data),
      }</script>`
    : `${['app', 'auth', 'firestore'].map(name => `<script src="/old/${name}"></script>`).join('')}<script>${COMMON}
      firebase.initializeApp(${config})
      const db = firebase.firestore()
      window.app = {
        seen, failed,
        signIn: (email, password) => firebase.auth().signInWithEmailAndPassword(email, password).then(() => null),
        watch: path => void db.doc(path).onSnapshot(got => told(path, got.data()), failed),
        read: async path => (await db.doc(path).get()).data(),
        list: async uid => (await db.collection('kc_notes').where('owner', '==', uid).get()).docs.map(one => one.id),
        change: (path, data) => db.doc(path).update(data),
      }</script>`

interface Settings {
  readonly files: LibraryFiles
  readonly config: object
  /** Where the lab answers for one of Google's addresses: a port on this computer. */
  readonly portOf: (host: string) => number
}

export async function startPages(t: TestContext, { files, config, portOf }: Settings) {
  // Version 8 signs in at `www`.
  const names = ['firestore', 'identitytoolkit', 'securetoken', 'www']
  const hosts = names.map(name => `${name}.googleapis.com`)
  const rules = hosts.map(host => `MAP ${host}:443 127.0.0.1:${portOf(host)}`)
  const browser = await chromium.launch({
    args: [
      `--host-resolver-rules=${rules.join(',')},MAP * ~NOTFOUND,EXCLUDE 127.0.0.1`,
      // This test answers for the app itself, so to Chromium its pages come from outside and the lab does not.
      '--disable-features=LocalNetworkAccessChecks',
    ],
  })
  t.after(() => browser.close())
  let signedInAgain = 0
  return {
    /** How often a page signed in again because the network of this computer had changed. */
    signedInAgain: () => signedInAgain,
    /** One page of a person of its own, in a browser of its own. */
    async open(library: Library) {
      const context = await browser.newContext({ ignoreHTTPSErrors: true })
      await context.route(`${APP}/**`, route => {
        const path = new URL(route.request().url()).pathname.slice(1)
        return path === ''
          ? route.fulfill({
              contentType: 'text/html',
              body: pageOf(library, JSON.stringify(config)),
            })
          : route.fulfill({
              contentType: 'text/javascript',
              body: files[path as keyof LibraryFiles],
            })
      })
      const page = await context.newPage()
      await page.goto(APP)
      await page.waitForFunction('window.app !== undefined')
      return pageActions(page, () => signedInAgain++)
    },
  }
}

function pageActions(page: Page, onSignInAgain: () => void) {
  /** What the browser says of each request that got no answer. The library calls every one of them `network-request-failed`. */
  const lost: { readonly to: string; readonly why: string }[] = []
  page.on('requestfailed', request => {
    const { host, pathname } = new URL(request.url())
    lost.push({ to: host + pathname, why: request.failure()?.errorText ?? 'no reason given' })
  })
  /** Calls one of the page's functions; a refusal gives its code. */
  const call = (name: string, ...values: unknown[]): Promise<any> =>
    page.evaluate(
      async ([its, given]) => {
        const { app } = globalThis as any
        try {
          return (await app[its as string](...(given as unknown[]))) ?? null
        } catch (error) {
          return (error as { code: string }).code
        }
      },
      [name, values],
    )
  return {
    signIn: async (email: string, password: string): Promise<void> => {
      // Each further sign-in needs a further change of the network, so there is nothing to count.
      for (;;) {
        lost.length = 0
        const answer = await call('signIn', email, password)
        if (typeof answer !== 'string') return
        if (lost.length === 0 || lost.some(({ why }) => why !== NETWORK_CHANGED)) {
          const told = lost.map(({ to, why }) => `${to}: ${why}`).join(', ') || 'none'
          throw new Error(
            `the page did not sign in: ${answer} (requests without an answer: ${told})`,
          )
        }
        onSignInAgain()
      }
    },
    watch: (path: string) => call('watch', path),
    read: (path: string) => call('read', path),
    list: (uid: string) => call('list', uid),
    change: (path: string, data: object) => call('change', path, data),
    /** Waits until the page was told something with these words, and gives back everything it was told. */
    async told(words: string): Promise<string[]> {
      await page.waitForFunction(
        its => (globalThis as any).app.seen.some((one: string) => one.includes(its)),
        words,
      )
      return page.evaluate('window.app.seen')
    },
    leave: () => page.context().close(),
  }
}
export type OpenPage = Awaited<ReturnType<Awaited<ReturnType<typeof startPages>>['open']>>
