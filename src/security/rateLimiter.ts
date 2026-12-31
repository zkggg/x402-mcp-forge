/**
 * EdgeGuard MCP Server — Bounded Sliding-Window Rate Limiter (`src/security/rateLimiter.ts`)
 * Pure in-isolate memory sliding window with automatic stale bucket eviction.
 */

export interface RateLimitCheck {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
}

interface BucketRecord {
  timestamps: number[];
  lastSeenMs: number;
}

export class SlidingWindowRateLimiter {
  private readonly buckets: Map<string, BucketRecord>;
  private readonly maxKeys: number;
  private readonly windowMs: number;

  constructor(options?: { maxKeys?: number; windowMs?: number }) {
    this.buckets = new Map();
    this.maxKeys = options?.maxKeys ?? 4096;
    this.windowMs = options?.windowMs ?? 60_000;
  }

  check(clientKey: string, maxRequestsPerWindow: number, nowMs: number = Date.now()): RateLimitCheck {
    const safeLimit = Math.max(1, Math.floor(maxRequestsPerWindow || 120));
    const cutoff = nowMs - this.windowMs;

    if (this.buckets.size >= this.maxKeys && !this.buckets.has(clientKey)) {
      this.evictStale(cutoff);
    }

    let record = this.buckets.get(clientKey);
    if (!record) {
      record = { timestamps: [], lastSeenMs: nowMs };
      this.buckets.set(clientKey, record);
    }

    // Prune timestamps outside the current window
    let firstValidIdx = 0;
    while (firstValidIdx < record.timestamps.length && record.timestamps[firstValidIdx] <= cutoff) {
      firstValidIdx += 1;
    }
    if (firstValidIdx > 0) {
      record.timestamps = record.timestamps.slice(firstValidIdx);
    }
    record.lastSeenMs = nowMs;

    if (record.timestamps.length >= safeLimit) {
      const oldestInWindow = record.timestamps[0] ?? nowMs;
      const retryAfterMs = Math.max(1000, oldestInWindow + this.windowMs - nowMs);
      return {
        allowed: false,
        limit: safeLimit,
        remaining: 0,
        retryAfterSeconds: Math.ceil(retryAfterMs / 1000),
      };
    }

    record.timestamps.push(nowMs);
    return {
      allowed: true,
      limit: safeLimit,
      remaining: Math.max(0, safeLimit - record.timestamps.length),
      retryAfterSeconds: 0,
    };
  }

  reset(): void {
    this.buckets.clear();
  }

  private evictStale(cutoffMs: number): void {
    for (const [key, rec] of this.buckets.entries()) {
      if (rec.lastSeenMs <= cutoffMs) {
        this.buckets.delete(key);
      }
    }
    if (this.buckets.size >= this.maxKeys) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey !== undefined) {
        this.buckets.delete(oldestKey);
      }
    }
  }
}

export const defaultRateLimiter = new SlidingWindowRateLimiter();
