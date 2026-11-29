import { NextRequest, NextResponse } from 'next/server'
import { requireAdmin } from '@/lib/serverAuth'
import { isValidCloudUrl } from '@/lib/cloudConfig'

export const dynamic = 'force-dynamic'

const CLOUD_URL = process.env.BUNKERAI_CLOUD_URL || 'https://api.bunkerai.dev'

export async function POST(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth
  if (!isValidCloudUrl(CLOUD_URL)) {
    return NextResponse.json({ error: 'Invalid cloud URL' }, { status: 500 })
  }

  const body = await request.json()
  try {
    const resp = await fetch(`${CLOUD_URL}/auth/recover-api-key`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      cache: 'no-store',
    })
    const data = await resp.json()
    return NextResponse.json(data, { status: resp.status })
  } catch {
    return NextResponse.json({ error: 'Cloud service unreachable' }, { status: 502 })
  }
}
