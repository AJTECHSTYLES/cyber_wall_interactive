export const dynamic = 'force-dynamic';

export default async function StatusPage() {
  let ready = false;
  try {
    const response = await fetch(new URL('/ready', process.env.API_ORIGIN), {
      cache: 'no-store', signal: AbortSignal.timeout(6000)
    });
    ready = response.ok && (await response.json()).status === 'ready';
  } catch {
    ready = false;
  }
  return <main><p>Scam Shield</p><h1>Service status</h1><a href="/scanner.html">Check a suspicious message</a>
    <strong>{ready ? 'Ready' : 'Unavailable'}</strong>
    <p>{ready ? 'The API can reach PostgreSQL and Redis.' :
      'Check that the API, PostgreSQL and Redis are running, then check again.'}</p>
    <a href="/">Check again</a></main>;
}
