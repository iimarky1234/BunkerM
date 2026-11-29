import { NextRequest, NextResponse } from 'next/server'
import { readFile } from 'fs/promises'
import { ANNOTATIONS_FILE, atomicWriteFileSync } from '@/lib/dataDir'
import { requireAuth } from '@/lib/serverAuth'

export async function GET(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  try {
    const raw = await readFile(ANNOTATIONS_FILE, 'utf-8')
    return NextResponse.json(JSON.parse(raw))
  } catch {
    return NextResponse.json([])
  }
}

export async function POST(request: NextRequest) {
  const auth = await requireAuth(request)
  if (auth instanceof NextResponse) return auth

  const annotations = await request.json()
  atomicWriteFileSync(ANNOTATIONS_FILE, JSON.stringify(annotations, null, 2), 0o600)
  return NextResponse.json({ ok: true })
}
