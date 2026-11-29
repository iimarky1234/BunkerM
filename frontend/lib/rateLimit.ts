interface RateEntry {
  timestamps: number[]
}

const buckets = new Map<string, RateEntry>()
const MAX_ENTRIES = 10_000

export function checkRateLimit(
  bucket: string,
  identifier: string,
  maxRequests: number,
  windowMs: number
): { allowed: boolean; retryAfterSec: number } {
  const now = Date.now()
  const cutoff = now - windowMs
  const key = `${bucket}:${identifier}`

  if (buckets.size > MAX_ENTRIES) {
    for (const [k, entry] of Array.from(buckets.entries())) {
      const recent = entry.timestamps.filter((t: number) => t > cutoff)
      if (recent.length === 0) {
        buckets.delete(k)
      } else {
        entry.timestamps = recent
      }
      if (buckets.size <= MAX_ENTRIES / 2) break
    }
  }

  const entry = buckets.get(key)
  const recent = entry ? entry.timestamps.filter((t) => t > cutoff) : []

  if (recent.length >= maxRequests) {
    const oldest = recent[0]
    const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000))
    buckets.set(key, { timestamps: recent })
    return { allowed: false, retryAfterSec }
  }

  recent.push(now)
  buckets.set(key, { timestamps: recent })
  return { allowed: true, retryAfterSec: 0 }
}

export function getClientIp(headers: Headers): string {
  const forwarded = headers.get('x-forwarded-for')
  if (forwarded) {
    return forwarded.split(',')[0].trim()
  }
  return headers.get('x-real-ip')?.trim() || 'unknown'
}
