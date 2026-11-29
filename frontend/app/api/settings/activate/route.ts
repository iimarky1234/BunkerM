import { NextRequest, NextResponse } from 'next/server'
import { getApiKey } from '@/lib/apiKey'
import { requireAdmin } from '@/lib/serverAuth'

export const dynamic = 'force-dynamic'

const AGENT_API = 'http://127.0.0.1:1006'

export async function POST(request: NextRequest) {
  const auth = await requireAdmin(request)
  if (auth instanceof NextResponse) return auth

  const apiKey = getApiKey()
  if (!apiKey) {
    return NextResponse.json({ error: 'API key not configured' }, { status: 503 })
  }

  try {
    const { key } = await request.json()
    const resp = await fetch(`${AGENT_API}/activate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': apiKey },
      body: JSON.stringify({ key }),
    })
    const data = await resp.json()
    return NextResponse.json(data, { status: resp.status })
  } catch {
    return NextResponse.json({ error: 'Agent service unreachable' }, { status: 502 })
  }
}
