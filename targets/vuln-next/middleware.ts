// Demo middleware: pass-through, so the deliberately vulnerable routes still answer.
import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';

export function middleware(request: NextRequest) {
  const response = NextResponse.next();
  response.headers.set('x-demo-middleware', '1');
  return response;
}

export const config = { matcher: ['/api/:path*'] };
