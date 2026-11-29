import { NextRequest, NextResponse } from 'next/server'
import { COOKIE_NAME, verifyToken } from '@/lib/auth'
import { findUserById, stripHash } from '@/lib/users'
import type { User } from '@/types'

const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

function isAllowedOrigin(request: NextRequest): boolean {
  const origin = request.headers.get('origin')
  if (!origin) return true

  try {
    const originUrl = new URL(origin)
    const requestHost =
      request.headers.get('x-forwarded-host') || request.headers.get('host')
    if (requestHost && originUrl.host === requestHost) {
      return true
    }
    const frontendUrl = process.env.FRONTEND_URL
    if (frontendUrl && originUrl.origin === new URL(frontendUrl).origin) {
      return true
    }
  } catch {
    return false
  }
  return false
}

export async function requireAuth(
  request: NextRequest
): Promise<{ user: User } | NextResponse> {
  if (STATE_CHANGING_METHODS.has(request.method) && !isAllowedOrigin(request)) {
    return NextResponse.json({ error: 'Invalid request origin' }, { status: 403 })
  }

  const token = request.cookies.get(COOKIE_NAME)?.value
  if (!token) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  }

  const payload = await verifyToken(token)
  if (!payload) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  }

  const liveUser = findUserById(payload.id)
  if (!liveUser) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
  }

  if ((liveUser.tokenVersion ?? 0) !== (payload.tokenVersion ?? 0)) {
    return NextResponse.json({ error: 'Session expired' }, { status: 401 })
  }

  return { user: stripHash(liveUser) }
}

export async function requireAdmin(
  request: NextRequest
): Promise<{ user: User } | NextResponse> {
  const result = await requireAuth(request)
  if (result instanceof NextResponse) return result
  if (result.user.role !== 'admin') {
    return NextResponse.json({ error: 'Forbidden' }, { status: 403 })
  }
  return result
}
