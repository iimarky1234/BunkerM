import { NextRequest, NextResponse } from 'next/server'
import { consumeRecoveryToken, updateUserPassword } from '@/lib/users'
import { checkRateLimit, getClientIp } from '@/lib/rateLimit'

export async function POST(request: NextRequest) {
  const ip = getClientIp(request.headers)
  const rl = checkRateLimit('reset-password', ip, 5, 60_000)
  if (!rl.allowed) {
    return NextResponse.json(
      { error: 'Too many requests. Please try again later.' },
      { status: 429, headers: { 'Retry-After': String(rl.retryAfterSec) } }
    )
  }

  const { token, password } = await request.json()

  if (!token || !password) {
    return NextResponse.json({ error: 'Token and new password are required' }, { status: 400 })
  }
  if (typeof password !== 'string' || password.length < 10) {
    return NextResponse.json(
      { error: 'Password must be at least 10 characters' },
      { status: 400 }
    )
  }

  const user = await consumeRecoveryToken(token)
  if (!user) {
    return NextResponse.json({ error: 'Invalid or expired reset link' }, { status: 400 })
  }

  const updated = await updateUserPassword(user.id, password)
  if (!updated) {
    return NextResponse.json({ error: 'User not found' }, { status: 404 })
  }

  return NextResponse.json({ ok: true })
}
