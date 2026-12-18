/** In-memory token bucket per key with bounded LRU eviction. */
export function createLimiter({ capacity, perSec, max = 50000, now = Date.now }) {
  const buckets = new Map();
  const refill = (b, t) => Math.min(capacity, b.tokens + ((t - b.at) / 1000) * perSec);

  return {
    take(key) {
      const t = now();
      let b = buckets.get(key);
      if (b) {
        // Refresh insertion order for LRU eviction.
        buckets.delete(key);
        buckets.set(key, b);
      } else {
        if (buckets.size >= max) this.sweep();
        if (buckets.size >= max) buckets.delete(buckets.keys().next().value);
        b = { tokens: capacity, at: t };
        buckets.set(key, b);
      }
      b.tokens = refill(b, t);
      b.at = t;
      if (b.tokens < 1) return false;
      b.tokens -= 1;
      return true;
    },
    sweep() {
      const t = now();
      for (const [k, b] of buckets) if (refill(b, t) >= capacity) buckets.delete(k);
    },
  };
}
