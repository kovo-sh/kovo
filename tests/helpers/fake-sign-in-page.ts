/**
 * `page.getByRole('button', { disabled: false })` for a sign-in page fake whose locators each already answer for one
 * element: the driver intersects a submit selector with it (`locator.and`, `chooseSubmitControl`) and a fake's `and`
 * keeps its own locator, so this one is never read and matches nothing itself.
 */
import type { AuthBrowserLocator } from '../../src/server/boundary/auth/auth-browser-driver.ts'

export function fakeRoleButtons(): AuthBrowserLocator {
  const unread = async (): Promise<never> => {
    throw new Error('fake getByRole locator is only an and() operand')
  }
  const locator: AuthBrowserLocator = {
    count: async () => 0,
    first: () => locator,
    and: () => locator,
    filter: () => locator,
    waitFor: unread,
    fill: unread,
    pressSequentially: unread,
    evaluateAll: unread,
    click: unread,
    press: unread,
  }
  return locator
}
