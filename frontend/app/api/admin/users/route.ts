import { NextRequest, NextResponse } from 'next/server'
import { createUser, findUserByEmail, readUsers, stripHash } from '@/lib/users'
import { requireAdmin } from '@/lib/serverAuth'

// GET /api/admin/users — list all users
export async function GET(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  const users = readUsers().map(stripHash)
  return NextResponse.json({ users })
}

// POST /api/admin/users — create a new user
export async function POST(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  const { email, password, firstName, lastName, role } = await request.json()
  if (!email || !password || !firstName || !lastName) {
    return NextResponse.json({ error: 'All fields are required' }, { status: 400 })
  }
  if (typeof password !== 'string' || password.length < 10) {
    return NextResponse.json(
      { error: 'Password must be at least 10 characters' },
      { status: 400 }
    )
  }
  if (findUserByEmail(email)) {
    return NextResponse.json({ error: 'Email already registered' }, { status: 409 })
  }

  const newUser = await createUser({
    email,
    password,
    firstName,
    lastName,
    role: role === 'admin' ? 'admin' : 'user',
  })

  return NextResponse.json({ user: stripHash(newUser) }, { status: 201 })
}
