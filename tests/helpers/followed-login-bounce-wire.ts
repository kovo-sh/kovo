/** Wire bytes of a followed login bounce, shared by the EA-08 kernel suites: the redirect stub and its landing pages. */
export const HTML = Object.freeze({ 'content-type': 'text/html; charset=utf-8' })
export const bounceTo = (location: string): Record<string, string> => ({ ...HTML, location })

const page = (body: string): string =>
  `<!DOCTYPE html><html><head><title>App</title></head><body>${body}</body></html>`
const LOGIN_FORM =
  '<form method="post" action="/login"><label>Email<input type="email" name="email"></label>' +
  '<label>Password<input type="password" name="password" autocomplete="current-password"></label>' +
  '<button>Continue</button></form>'

/** A standalone single-credential login gate. */
export const LOGIN_GATE = page(`<main>${LOGIN_FORM}</main>`)
/** A public page that merely carries a sign-in dialog. */
export const PUBLIC_PAGE_WITH_DIALOG = page(`<p>Catalogue</p><dialog>${LOGIN_FORM}</dialog>`)
