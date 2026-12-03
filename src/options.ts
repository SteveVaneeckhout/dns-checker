import type { CheckOptions, ResolvedOptions } from "./types.js";

export function resolveOptions(hostname: string, opts?: CheckOptions): ResolvedOptions {
  const base: ResolvedOptions = {
    url: opts?.url ?? `https://${hostname}/`,
    timeoutMs: opts?.timeoutMs ?? 5000,
    resolver: opts?.resolver ?? "1.1.1.1",
    bodyLimit: opts?.bodyLimit ?? 1024 * 1024,
    similarityThreshold: opts?.similarityThreshold ?? 0.9,
  };
  const threshold = base.similarityThreshold;
  if (!Number.isFinite(threshold) || threshold < 0 || threshold > 1) {
    throw new Error(`invalid similarityThreshold: ${threshold} (expected a number from 0 to 1)`);
  }
  if (opts?.trustAnchors) base.trustAnchors = opts.trustAnchors;
  if (opts?.canonicalOrigin !== undefined) {
    const canonical = URL.parse(opts.canonicalOrigin);
    if (canonical === null || (canonical.protocol !== "https:" && canonical.protocol !== "http:")) {
      throw new Error(`invalid canonicalOrigin: ${opts.canonicalOrigin}`);
    }
    base.canonicalOrigin = canonical.origin;
  }
  return base;
}

export function normalizeHostname(host: string): string {
  const trimmed = host.trim().toLowerCase();
  if (trimmed.length === 0) {
    throw new Error("hostname is empty");
  }
  return trimmed.endsWith(".") ? trimmed.slice(0, -1) : trimmed;
}
