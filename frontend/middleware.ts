import { NextRequest, NextResponse } from 'next/server'
import { jwtVerify } from 'jose'

const KNOWN_PLACEHOLDERS = new Set([
  'fallback-secret-change-in-production',
  'bunkerm-secret-please-change-in-production',
  'build-time-placeholder',
])

function getSecret(): Uint8Array | null {
  const raw = process.env.AUTH_SECRET?.trim() || ''
  if (!raw || raw.length < 32 || KNOWN_PLACEHOLDERS.has(raw)) {
    return null
  }
  return new TextEncoder().encode(raw)
}

const COOKIE_NAME = 'bunkerm_token'

const PUBLIC_PAGE_PATHS = [
  '/login',
  '/register',
  '/forgot-password',
  '/reset-password',
  '/setup',
]

const PUBLIC_API_PATHS = [
  '/api/health',
  '/api/auth/login',
  '/api/auth/logout',
  '/api/auth/register',
  '/api/auth/setup-status',
  '/api/auth/forgot-password',
  '/api/auth/reset-password',
]

const ADMIN_API_PREFIXES = [
  '/api/admin',
  '/api/settings',
  '/api/proxy/config',
  '/api/proxy/dynsec',
  '/api/proxy/aws-bridge',
  '/api/proxy/azure-bridge',
  '/api/ai/billing',
  '/api/ai/local-llm/config',
]

const HOST_RE = /^[a-zA-Z0-9.-]+(:\d{1,5})?$/

function publicUrl(request: NextRequest, pathname: string): URL {
  const configured = process.env.FRONTEND_URL?.trim()
  if (configured) {
    try {
      return new URL(pathname, configured)
    } catch {
      // fall through
    }
  }
  const rawHost = request.headers.get('host') ?? request.nextUrl.host
  const host = HOST_RE.test(rawHost) ? rawHost : request.nextUrl.host
  const rawProto = request.headers.get('x-forwarded-proto') ?? 'http'
  const proto = rawProto === 'https' ? 'https' : 'http'
  return new URL(pathname, `${proto}://${host}`)
}

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl

  if (PUBLIC_API_PATHS.some((p) => pathname === p || pathname.startsWith(`${p}/`))) {
    return NextResponse.next()
  }

  const isApi = pathname.startsWith('/api/')
  const isPublicPage = PUBLIC_PAGE_PATHS.some((p) => pathname.startsWith(p))
  const secret = getSecret()

  if (!secret) {
    if (isApi) {
      return NextResponse.json(
        { error: 'Server authentication secret is not configured' },
        { status: 500 }
      )
    }
    if (isPublicPage) return NextResponse.next()
    return new NextResponse('Server misconfigured: AUTH_SECRET missing', { status: 500 })
  }

  const token = request.cookies.get(COOKIE_NAME)?.value

  if (!token) {
    if (isApi) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
    }
    if (isPublicPage) return NextResponse.next()
    return NextResponse.redirect(publicUrl(request, '/login'))
  }

  try {
    const { payload } = await jwtVerify(token, secret)

    if (isPublicPage) {
      return NextResponse.redirect(publicUrl(request, '/dashboard'))
    }

    if (pathname.startsWith('/admin')) {
      if (payload.role !== 'admin') {
        return NextResponse.redirect(publicUrl(request, '/dashboard'))
      }
    }

    if (ADMIN_API_PREFIXES.some((prefix) => pathname.startsWith(prefix))) {
      // Allow non-admin read of activation-status / cloud-status if needed by header/nav
      const isPublicStatusRead =
        request.method === 'GET' &&
        (pathname === '/api/settings/activation-status' ||
          pathname === '/api/settings/cloud-status')
      if (!isPublicStatusRead && payload.role !== 'admin') {
        return NextResponse.json({ error: 'Forbidden' }, { status: 403 })
      }
    }

    return NextResponse.next()
  } catch {
    if (isApi) {
      const res = NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
      res.cookies.delete(COOKIE_NAME)
      return res
    }
    if (isPublicPage) return NextResponse.next()
    const response = NextResponse.redirect(publicUrl(request, '/login'))
    response.cookies.delete(COOKIE_NAME)
    return response
  }
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico|.*\\.png$).*)'],
}
