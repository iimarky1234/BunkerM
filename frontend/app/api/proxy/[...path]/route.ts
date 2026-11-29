import { NextRequest, NextResponse } from 'next/server'
import { getApiKey } from '@/lib/apiKey'
import { requireAdmin, requireAuth } from '@/lib/serverAuth'

// Service registry: first path segment -> Python backend base URL
const SERVICES: Record<string, string> = {
  dynsec: 'http://127.0.0.1:1000/api/v1',
  monitor: 'http://127.0.0.1:1001/api/v1',
  clientlogs: 'http://127.0.0.1:1002/api/v1',
  'aws-bridge': 'http://127.0.0.1:1003/api/v1',
  'azure-bridge': 'http://127.0.0.1:1004/api/v1',
  config: 'http://127.0.0.1:1005/api/v1',
  ai: process.env.AI_SERVICE_URL || 'http://127.0.0.1:8100',
  history: 'http://127.0.0.1:1007/api/v1',
}

const ADMIN_ONLY_SERVICES = new Set([
  'config',
  'dynsec',
  'aws-bridge',
  'azure-bridge',
])

function requiresAdminRole(service: string, method: string, rest: string[]): boolean {
  if (ADMIN_ONLY_SERVICES.has(service)) return true
  const subPath = rest.join('/').toLowerCase()
  if (service === 'history' && (method === 'DELETE' || subPath.startsWith('replay'))) {
    return true
  }
  if (
    service === 'clientlogs' &&
    method !== 'GET' &&
    (subPath.startsWith('enable') || subPath.startsWith('disable'))
  ) {
    return true
  }
  if (service === 'monitor' && method !== 'GET' && subPath.startsWith('publish')) {
    return true
  }
  return false
}

async function handler(
  req: NextRequest,
  { params }: { params: { path: string[] } }
) {
  const [service, ...rest] = params.path
  const base = SERVICES[service]

  if (!base) {
    return NextResponse.json({ error: `Unknown service: ${service}` }, { status: 404 })
  }

  const auth = requiresAdminRole(service, req.method, rest)
    ? await requireAdmin(req)
    : await requireAuth(req)
  if (auth instanceof NextResponse) return auth

  // Guard against path traversal in proxy path segments
  for (const seg of rest) {
    if (
      !seg ||
      seg === '.' ||
      seg === '..' ||
      seg.includes('/') ||
      seg.includes('\\') ||
      seg.toLowerCase().includes('%2f') ||
      seg.toLowerCase().includes('%5c')
    ) {
      return NextResponse.json({ error: 'Invalid proxy path segment' }, { status: 400 })
    }
  }

  const baseUrl = new URL(base)
  const encodedPath = rest.map((s) => encodeURIComponent(s)).join('/')
  const upstreamUrl = new URL(`${base.replace(/\/+$/, '')}/${encodedPath}`)
  if (!upstreamUrl.pathname.startsWith(baseUrl.pathname)) {
    return NextResponse.json({ error: 'Invalid proxy path' }, { status: 400 })
  }
  req.nextUrl.searchParams.forEach((v, k) => upstreamUrl.searchParams.set(k, v))

  const apiKey = getApiKey()
  if (!apiKey) {
    return NextResponse.json({ error: 'Backend API key is not configured' }, { status: 503 })
  }

  const forwardHeaders = new Headers()
  forwardHeaders.set('X-API-Key', apiKey)
  const contentType = req.headers.get('content-type')
  if (contentType) forwardHeaders.set('content-type', contentType)

  const body = ['GET', 'HEAD'].includes(req.method) ? undefined : await req.arrayBuffer()

  try {
    const upstream = await fetch(upstreamUrl.toString(), {
      method: req.method,
      headers: forwardHeaders,
      body: body ?? undefined,
    })

    const responseBody = await upstream.arrayBuffer()
    const responseHeaders = new Headers()
    upstream.headers.forEach((v, k) => {
      if (!['content-encoding', 'transfer-encoding', 'connection'].includes(k.toLowerCase())) {
        responseHeaders.set(k, v)
      }
    })

    return new NextResponse(responseBody, {
      status: upstream.status,
      headers: responseHeaders,
    })
  } catch (err) {
    console.error(`[proxy] upstream error for ${service}:`, err)
    return NextResponse.json({ error: 'Upstream service unavailable' }, { status: 502 })
  }
}

export const GET = handler
export const POST = handler
export const PUT = handler
export const DELETE = handler
export const OPTIONS = handler
