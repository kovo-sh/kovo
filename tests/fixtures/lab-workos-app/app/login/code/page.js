export default async function Code({ searchParams }) {
  const { email } = await searchParams
  return (
    <form method="post" action="/login/verify">
      <input type="hidden" name="email" value={email} />
      <input name="code" autoComplete="one-time-code" />
      <button type="submit">Sign in</button>
    </form>
  )
}
