import type { DnsTransport } from "../net/dns.js";
import type { HttpFetchResult, HttpTransport } from "../net/http.js";
import { stringRecords } from "../net/records.js";
import type { ResolvedOptions, SamenessResponse, SamenessResult } from "../types.js";
import { errorMessage } from "../util/errors.js";
import { jaccard, shingleSet } from "../util/similarity.js";

/**
 * When a response falls below the threshold, it still matches if it is at most this much less
 * similar to the reference than the reference page is to itself on a second request.
 */
const BASELINE_MARGIN = 0.02;

/**
 * The baseline never lowers the bar below this. A page that differs this much from itself
 * says nothing about whether another address serves the same site.
 */
const BASELINE_FLOOR = 0.5;

type Family = SamenessResponse["family"];

interface Fetched {
  address: string;
  family: Family;
  res?: HttpFetchResult;
  error?: string;
}

const formatScore = (n: number): string => n.toFixed(4);

/** Same status and same `Location`: only then are the bodies worth comparing. */
function sameShape(a: HttpFetchResult, b: HttpFetchResult): boolean {
  return a.status === b.status && a.headers["location"] === b.headers["location"];
}

function shapeDifference(ref: HttpFetchResult, other: HttpFetchResult): string {
  if (ref.status !== other.status) return `status ${other.status}, reference has ${ref.status}`;
  const loc = (r: HttpFetchResult): string => r.headers["location"] ?? "(none)";
  return `Location ${loc(other)}, reference has ${loc(ref)}`;
}

/** Body similarities between responses, by index. Each candidate reference's set is built once. */
class Similarities {
  private readonly sets = new Map<number, Set<number>>();
  private readonly scores = new Map<string, number>();

  constructor(private readonly fetched: readonly Fetched[]) {}

  setOf(i: number): Set<number> {
    let set = this.sets.get(i);
    if (!set) {
      set = shingleSet(this.fetched[i]!.res!.body);
      this.sets.set(i, set);
    }
    return set;
  }

  /** Similarity of `other` to `ref`; caches `ref`'s shingle set, not `other`'s. */
  get(ref: number, other: number): number {
    const key = ref < other ? `${ref}:${other}` : `${other}:${ref}`;
    let score = this.scores.get(key);
    if (score === undefined) {
      const otherSet = this.sets.get(other) ?? shingleSet(this.fetched[other]!.res!.body);
      score = jaccard(this.setOf(ref), otherSet);
      this.scores.set(key, score);
    }
    return score;
  }
}

/**
 * Picks the response most others agree with, so one misconfigured address is reported as the
 * odd one out instead of making every other address look wrong. Candidates are tried in
 * order (IPv4 first); a response that already agrees with an earlier candidate is not tried.
 */
function pickReference(
  candidates: readonly number[],
  agrees: (ref: number, other: number) => boolean,
): number {
  let best = candidates[0]!;
  let bestCount = 0;
  const covered = new Set<number>();
  for (const c of candidates) {
    if (covered.has(c)) continue;
    const group = candidates.filter((o) => o === c || agrees(c, o));
    for (const o of group) covered.add(o);
    if (group.length > bestCount) {
      best = c;
      bestCount = group.length;
    }
    if (group.length * 2 > candidates.length) break;
  }
  return best;
}

async function resolveAll(
  dns: DnsTransport,
  hostname: string,
  errors: string[],
): Promise<{ address: string; family: Family }[]> {
  const lookup = async (type: "A" | "AAAA", family: Family) => {
    let addresses: string[] = [];
    try {
      addresses = [...new Set(await stringRecords(dns, type, hostname))];
    } catch (e) {
      errors.push(`${type} lookup: ${errorMessage(e)}`);
    }
    if (addresses.length === 0) errors.push(`no ${family} address available`);
    return addresses.map((address) => ({ address, family }));
  };
  const [v4, v6] = await Promise.all([lookup("A", "IPv4"), lookup("AAAA", "IPv6")]);
  return [...v4, ...v6];
}

export async function runSamenessCheck(
  hostname: string,
  opts: ResolvedOptions,
  dns: DnsTransport,
  http: HttpTransport,
): Promise<SamenessResult> {
  const errors: string[] = [];
  const threshold = opts.similarityThreshold;
  const fetchFrom = (address: string): Promise<HttpFetchResult> =>
    http.get({
      address,
      servername: hostname,
      url: opts.url,
      timeoutMs: opts.timeoutMs,
      bodyLimit: opts.bodyLimit,
    });

  const targets = await resolveAll(dns, hostname, errors);
  const fetched: Fetched[] = await Promise.all(
    targets.map(async (t): Promise<Fetched> => {
      try {
        return { ...t, res: await fetchFrom(t.address) };
      } catch (e) {
        return { ...t, error: errorMessage(e) };
      }
    }),
  );

  const answered = fetched.flatMap((f, i) => (f.res ? [i] : []));
  const sims = new Similarities(fetched);
  const res = (i: number): HttpFetchResult => fetched[i]!.res!;
  let passes = (score: number): boolean => score >= threshold;
  const agrees = (ref: number, other: number): boolean =>
    sameShape(res(ref), res(other)) && passes(sims.get(ref, other));

  let ref = answered.length > 0 ? pickReference(answered, agrees) : undefined;
  let baseline: number | undefined;
  let floor: number | undefined;

  // Small or dynamic pages can fall below the threshold against themselves (a CSRF token in a
  // 2 KB page costs about 9%). Measure that noise on the reference address and accept any
  // response that is about as similar to the reference as the reference is to itself.
  // Only a similarity shortfall can be rescued; a different status or Location cannot.
  const belowBar = (r: number, o: number): boolean =>
    o !== r && sameShape(res(r), res(o)) && !passes(sims.get(r, o));
  if (ref !== undefined && answered.some((o) => belowBar(ref!, o))) {
    const refAddress = fetched[ref]!.address;
    try {
      const again = await fetchFrom(refAddress);
      if (sameShape(res(ref), again)) {
        baseline = jaccard(sims.setOf(ref), shingleSet(again.body));
        const candidate = baseline - BASELINE_MARGIN;
        if (candidate >= BASELINE_FLOOR && candidate < threshold) {
          floor = candidate;
          passes = (score) => score >= threshold || score >= candidate;
          ref = pickReference(answered, agrees);
        }
      } else {
        errors.push(
          `${refAddress}: second request for the baseline returned ${shapeDifference(res(ref), again)}`,
        );
      }
    } catch (e) {
      errors.push(`${refAddress}: second request for the baseline failed: ${errorMessage(e)}`);
    }
  }

  const belowThreshold = (similarity: number): string => {
    const reason = `body similarity ${formatScore(similarity)} is below the threshold ${formatScore(threshold)}`;
    if (floor !== undefined) {
      return `${reason} and below the baseline ${formatScore(baseline!)} minus ${BASELINE_MARGIN}`;
    }
    if (baseline !== undefined && baseline - BASELINE_MARGIN < BASELINE_FLOOR) {
      return `${reason} (baseline ${formatScore(baseline)} is too low to use)`;
    }
    return reason;
  };

  const responses = fetched.map((f, i): SamenessResponse => {
    const head = { address: f.address, family: f.family };
    if (!f.res) return { ...head, match: false, error: `request failed: ${f.error}` };
    const location = f.res.headers["location"];
    const fields = {
      ...head,
      status: f.res.status,
      ...(location !== undefined ? { location } : {}),
      bodyBytes: f.res.body.length,
      truncated: f.res.truncated,
    };
    if (i === ref) return { ...fields, match: true };
    if (!sameShape(res(ref!), f.res)) {
      return { ...fields, match: false, error: shapeDifference(res(ref!), f.res) };
    }
    const similarity = sims.get(ref!, i);
    return passes(similarity)
      ? { ...fields, similarity, match: true }
      : { ...fields, similarity, match: false, error: belowThreshold(similarity) };
  });

  for (const r of responses) {
    if (r.error) errors.push(`${r.address} (${r.family}): ${r.error}`);
  }

  const match = responses.length > 0 && responses.every((r) => r.match);
  return {
    ok: match && errors.length === 0,
    errors,
    url: opts.url,
    threshold,
    ...(baseline !== undefined ? { baseline } : {}),
    ...(ref !== undefined ? { reference: fetched[ref]!.address } : {}),
    match,
    responses,
  };
}
