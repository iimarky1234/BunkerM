import { NextRequest, NextResponse } from 'next/server'
import { signToken, cookieOptions, COOKIE_NAME } from '@/lib/auth'
import { findUserById, stripHash, updateUserPassword, verifyPassword } from '@/lib/users'
import { requireAuth } from '@/lib/serverAuth'

export async function POST(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const { currentPassword, newPassword } = await request.json()
  if (!currentPassword || !newPassword) {
    return NextResponse.json({ error: 'All fields required' }, { status: 400 })
  }
  if (typeof newPassword !== 'string' || newPassword.length < 10) {
    return NextResponse.json(
      { error: 'Password must be at least 10 characters' },
      { status: 400 }
    )
  }

  const user = findUserById(auth.user.id)
  if (!user) {
    return NextResponse.json({ error: 'User not found' }, { status: 404 })
  }

  const valid = await verifyPassword(currentPassword, user.passwordHash)
  if (!valid) {
    return NextResponse.json({ error: 'Current password is incorrect' }, { status: 401 })
  }

  const updated = await updateUserPassword(user.id, newPassword)
  if (!updated) {
    return NextResponse.json({ error: 'User not found' }, { status: 404 })
  }

  const safeUser = stripHash(updated)
  const freshToken = await signToken(safeUser)
  const response = NextResponse.json({ message: 'Password changed successfully' }, { status: 200 })
  response.cookies.set(COOKIE_NAME, freshToken, cookieOptions())
  return response
}
