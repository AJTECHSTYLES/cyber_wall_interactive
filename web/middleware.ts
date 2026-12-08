import { NextRequest, NextResponse } from 'next/server';

// Single local web process. Keep memory bounded independently of client identity.
let windowStart = Date.now();
let count = 0;
export function middleware(req: NextRequest) {
  const now = Date.now();
  if (now - windowStart >= 60_000) {
    windowStart = now;
    count = 0;
  }
  if (++count > 360) {
    return new NextResponse('Wait one minute and retry.', {status: 429});
  }
  if (req.nextUrl.pathname === '/scan' && req.method === 'POST') return NextResponse.next();
  if (req.headers.has('transfer-encoding') || Number(req.headers.get('content-length')) > 0) {
    return new NextResponse('Open this page without sending a request body.', {status: 413});
  }
  if (!['GET', 'HEAD'].includes(req.method)) {
    return new NextResponse('Open this page with a browser.', {status: 405});
  }
  return NextResponse.next();
}
