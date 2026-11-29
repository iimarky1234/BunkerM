import { NextRequest, NextResponse } from 'next/server'
import bcrypt from 'bcryptjs'
import { readUsers, stripHash, withUsersLock, writeUsers } from '@/lib/users'
import { requireAdmin } from '@/lib/serverAuth'

// PATCH /api/admin/users/[id] — update user (name, email, password, role)
export async function PATCH(
  request: NextRequest,
  { params }: { params: { id: string } }
) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  const { id } = params
  const body = await request.json()

  if (body.password && (typeof body.password !== 'string' || body.password.length < 10)) {
    return NextResponse.json(
      { error: 'Password must be at least 10 characters' },
      { status: 400 }
    )
  }

  const newHash = body.password ? await bcrypt.hash(body.password, 12) : null

  const outcome = await withUsersLock(() => {
    const users = readUsers()
    const idx = users.findIndex((u) => u.id === id)
    if (idx === -1) return { status: 404 as const, error: 'User not found' }

    const user = users[idx]

    if (body.role === 'user' && user.role === 'admin') {
      const adminCount = users.filter((u) => u.role === 'admin').length
      if (adminCount <= 1) {
        return { status: 400 as const, error: 'Cannot downgrade the last admin account' }
      }
    }

    if (body.firstName) user.firstName = body.firstName
    if (body.lastName) user.lastName = body.lastName
    if (body.email) {
      const conflict = users.find(
        (u) => u.email.toLowerCase() === body.email.toLowerCase() && u.id !== id
      )
      if (conflict) return { status: 409 as const, error: 'Email already in use' }
      user.email = body.email
    }

    let bumpVersion = false
    if (body.role === 'admin' || body.role === 'user') {
      if (user.role !== body.role) bumpVersion = true
      user.role = body.role
    }
    if (newHash) {
      user.passwordHash = newHash
      bumpVersion = true
    }
    if (bumpVersion) {
      user.tokenVersion = (user.tokenVersion ?? 0) + 1
    }

    users[idx] = user
    writeUsers(users)
    return { status: 200 as const, user: stripHash(user) }
  })

  if (outcome.status !== 200) {
    return NextResponse.json({ error: outcome.error }, { status: outcome.status })
  }
  return NextResponse.json({ user: outcome.user })
}

// DELETE /api/admin/users/[id]
export async function DELETE(
  request: NextRequest,
  { params }: { params: { id: string } }
) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  const { id } = params

  if (auth.user.id === id) {
    return NextResponse.json({ error: 'Cannot delete your own account' }, { status: 400 })
  }

  const outcome = await withUsersLock(() => {
    const users = readUsers()
    const user = users.find((u) => u.id === id)
    if (!user) return { status: 404 as const, error: 'User not found' }

    if (user.role === 'admin') {
      const adminCount = users.filter((u) => u.role === 'admin').length
      if (adminCount <= 1) {
        return { status: 400 as const, error: 'Cannot delete the last admin account' }
      }
    }

    writeUsers(users.filter((u) => u.id !== id))
    return { status: 200 as const }
  })

  if (outcome.status !== 200) {
    return NextResponse.json({ error: outcome.error }, { status: outcome.status })
  }
  return NextResponse.json({ ok: true })
}
