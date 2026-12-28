# Sign-in fixture pages

Local pages for `tests/ui/persona-sign-in-real-browser.test.ts`: the real sign-in driver runs in headless Chromium
against each one, served from a loopback test server (`/api/*` answers in the test). Each page models one structural
shape of a real auth widget; none names or copies a vendor. Signing in sets a cookie through `/api/*` (or the native
`/form-login` POST) and navigates to `/home`.

- `hidden-submit-first.html`: hidden and `aria-hidden` `type=submit` decoys before a show-password toggle and an untyped
  visible "Continue"; only clicking "Continue" signs in (the decoys and Enter do nothing).
- `untyped-submit.html`: a native form whose only submit control is an untyped button; Enter is blocked.
- `late-render.html`: the form renders after load.
- `stepped.html`: identifier, then password, then a one-time code, each a separate step.
- `enter-only.html`: no form and no buttons; Enter in the password field signs in.
- `provider-refusal.html`: the sign-in API answers 403 with a JSON error envelope (synthetic words).
- `rate-limited.html`: the identifier step's API answers 429 with `Retry-After` and no next step renders.
- `never-renders.html`: no sign-in inputs ever render.
- `covered-submit.html`: the only submit control is covered by an overlay that Escape does not close.
- `moving-submit.html`: the only submit control never holds still, so clicking it times out.
