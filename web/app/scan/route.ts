export async function POST(req: Request) {
  const reader = req.body?.getReader();
  if (!reader) return Response.json({detail:'Enter a message.'},{status:400});
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const {done,value} = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 32768) {
      await reader.cancel();
      return Response.json({detail:'Shorten the message and retry.'},{status:413});
    }
    chunks.push(value);
  }
  try {
    const upstream = await fetch(new URL('/scan',process.env.API_ORIGIN),{
      method:'POST',headers:{'content-type':'application/json'},
      body:Buffer.concat(chunks),signal:AbortSignal.timeout(7000),cache:'no-store'
    });
    return new Response(upstream.body,{status:upstream.status,headers:{'content-type':'application/json','cache-control':'no-store'}});
  } catch {
    return Response.json({detail:'The scanner is unavailable. Start the API and retry.'},{status:503});
  }
}
