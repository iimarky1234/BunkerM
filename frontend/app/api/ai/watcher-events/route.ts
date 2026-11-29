import { NextRequest, NextResponse } from 'next/server'
import { getApiKey } from '@/lib/apiKey'
import { requireAuth } from '@/lib/serverAuth'

export const dynamic = 'force-dynamic'

const AGENT_API = 'http://127.0.0.1:1006'

export async function GET(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const apiKey = getApiKey()
  if (!apiKey) {
    return NextResponse.json({ events: [] })
  }

  const since = request.nextUrl.searchParams.get('since')
  const url = `${AGENT_API}/watcher-events${since ? `?since=${encodeURIComponent(since)}` : ''}`
  try {
    const resp = await fetch(url, { headers: { 'x-api-key': apiKey } })
    const data = await resp.json()
    return NextResponse.json(data)
  } catch {
    return NextResponse.json({ events: [] })
  }
}
