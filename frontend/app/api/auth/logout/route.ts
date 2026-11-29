import { NextResponse } from 'next/server'
import { COOKIE_NAME, clearCookieOptions } from '@/lib/auth'

export async function POST() {
  const response = NextResponse.json({ message: 'Logged out' }, { status: 200 })
  response.cookies.set(COOKIE_NAME, '', clearCookieOptions())
  return response
}
