import { NextRequest, NextResponse } from 'next/server'
import { requireAuth } from '@/lib/serverAuth'

export const dynamic = 'force-dynamic'

const DOCKER_HUB_TAGS_URL =
  'https://hub.docker.com/v2/repositories/bunkeriot/bunkerm/tags?page_size=25'
const CACHE_TTL_MS = 60 * 60 * 1000 // 1 hour

let cachedPayload: { results?: { name: string }[] } | null = null
let cacheExpiresAt = 0

export async function GET(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const now = Date.now()
  if (cachedPayload && now < cacheExpiresAt) {
    return NextResponse.json(cachedPayload)
  }

  try {
    const resp = await fetch(DOCKER_HUB_TAGS_URL, {
      headers: { Accept: 'application/json' },
      cache: 'no-store',
    })
    if (!resp.ok) {
      if (cachedPayload) return NextResponse.json(cachedPayload)
      return NextResponse.json({ error: 'Version check upstream error' }, { status: 502 })
    }
    const data = await resp.json()
    cachedPayload = {
      results: Array.isArray(data?.results)
        ? data.results.map((t: { name?: string }) => ({ name: String(t.name || '') }))
        : [],
    }
    cacheExpiresAt = now + CACHE_TTL_MS
    return NextResponse.json(cachedPayload)
  } catch {
    if (cachedPayload) return NextResponse.json(cachedPayload)
    return NextResponse.json({ error: 'Version check unavailable' }, { status: 502 })
  }
}
