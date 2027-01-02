export default function Login() {
  return (
    <>
      <form method="post" action="/login/password">
        <input type="email" name="email" autoComplete="email" />
        <input type="password" name="password" />
        <button type="submit">Sign in</button>
      </form>
      <form method="post" action="/login/mail">
        <input type="email" name="email" autoComplete="email" />
        <button type="submit">Mail me a code</button>
      </form>
    </>
  )
}
