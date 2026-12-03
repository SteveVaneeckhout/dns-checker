import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { runSamenessCheck } from "../../src/checks/sameness.ts";
import type { HttpFetchOptions, HttpFetchResult } from "../../src/net/http.ts";
import { resolveOptions } from "../../src/options.ts";
import type { CheckOptions } from "../../src/types.ts";
import { mockDns, mockHttp, packetWith } from "../helpers/mockTransports.ts";

const opts = (o?: CheckOptions) => resolveOptions("host.test", o);

function dnsWith(v4: string[], v6: string[]) {
  return mockDns((q) =>
    q.type === "A"
      ? packetWith(v4.map((data) => ({ name: q.name, type: "A", data })))
      : packetWith(v6.map((data) => ({ name: q.name, type: "AAAA", data }))),
  );
}

const ok = (body: string, status = 200, headers: Record<string, string> = {}): HttpFetchResult => ({
  status,
  headers,
  body: Buffer.from(body),
  truncated: false,
});

/** Records every request so tests can count them per address. */
function recordingHttp(handler: (o: HttpFetchOptions) => HttpFetchResult) {
  const calls: string[] = [];
  const http = mockHttp((o) => {
    calls.push(o.address);
    return handler(o);
  });
  return { http, calls };
}

/** Deterministic filler text of about `size` bytes, different per `seed`. */
function page(size: number, seed: string): string {
  let s = "";
  for (let i = 0; s.length < size; i++) {
    s += `<div class="item">${createHash("sha256").update(`${seed}${i}`).digest("hex").slice(0, 16)} lorem ipsum</div>\n`;
  }
  return s.slice(0, size);
}

/** A ~1 KB page with a fresh 32-character token on every request, like a CSRF token. */
function tokenPage() {
  const base = page(1000, "site");
  let n = 0;
  return () => {
    const token = createHash("sha256").update(String(n++)).digest("hex").slice(0, 32);
    return `${base.slice(0, 500)}<input name="csrf" value="${token}">${base.slice(500)}`;
  };
}

describe("runSamenessCheck", () => {
  it("matches identical responses from IPv4 and IPv6 without a baseline request", async () => {
    const { http, calls } = recordingHttp(() => ok("hello world"));
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1"], ["2001:db8::1"]),
      http,
    );
    expect(r.ok).toBe(true);
    expect(r.match).toBe(true);
    expect(r.errors).toEqual([]);
    expect(r.threshold).toBe(0.9);
    expect(r.reference).toBe("192.0.2.1");
    expect(r.baseline).toBeUndefined();
    expect(calls).toHaveLength(2);
    expect(r.responses).toEqual([
      {
        address: "192.0.2.1",
        family: "IPv4",
        status: 200,
        bodyBytes: 11,
        truncated: false,
        match: true,
      },
      {
        address: "2001:db8::1",
        family: "IPv6",
        status: 200,
        bodyBytes: 11,
        truncated: false,
        similarity: 1,
        match: true,
      },
    ]);
  });

  it("requests every A and AAAA address, IPv4 first, once each", async () => {
    const v4 = ["192.0.2.1", "192.0.2.2", "192.0.2.3"];
    const v6 = ["2001:db8::1", "2001:db8::2"];
    const { http, calls } = recordingHttp(() => ok("same page"));
    const r = await runSamenessCheck("host.test", opts(), dnsWith(v4, v6), http);
    expect(r.ok).toBe(true);
    expect(r.responses.map((x) => [x.address, x.family])).toEqual([
      ["192.0.2.1", "IPv4"],
      ["192.0.2.2", "IPv4"],
      ["192.0.2.3", "IPv4"],
      ["2001:db8::1", "IPv6"],
      ["2001:db8::2", "IPv6"],
    ]);
    expect([...calls].sort()).toEqual([...v4, ...v6].sort());
  });

  it("asks each address once when DNS lists it twice", async () => {
    const { http, calls } = recordingHttp(() => ok("same page"));
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1", "192.0.2.1"], ["2001:db8::1"]),
      http,
    );
    expect(r.responses).toHaveLength(2);
    expect(calls).toHaveLength(2);
  });

  it("singles out the one misconfigured address among eight, even when it is listed first", async () => {
    const v4 = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"];
    const v6 = ["2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4"];
    const site = page(20_000, "site");
    const wrong = page(20_000, "parked");
    const http = mockHttp((o) => ok(o.address === "192.0.2.1" ? wrong : site));
    const r = await runSamenessCheck("host.test", opts(), dnsWith(v4, v6), http);
    expect(r.ok).toBe(false);
    expect(r.match).toBe(false);
    expect(r.reference).toBe("192.0.2.2");
    const bad = r.responses.filter((x) => !x.match);
    expect(bad.map((x) => x.address)).toEqual(["192.0.2.1"]);
    expect(bad[0]!.similarity).toBeLessThan(0.1);
    expect(bad[0]!.error).toMatch(/body similarity 0\.\d{4} is below the threshold 0\.9000/);
    expect(r.errors).toEqual([`192.0.2.1 (IPv4): ${bad[0]!.error}`]);
  });

  it("does not match a different status and does not compare the bodies", async () => {
    const { http, calls } = recordingHttp((o) =>
      o.address === "2001:db8::1" ? ok("oops", 503) : ok("oops"),
    );
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1"], ["2001:db8::1"]),
      http,
    );
    expect(r.match).toBe(false);
    expect(r.ok).toBe(false);
    const v6 = r.responses[1]!;
    expect(v6.status).toBe(503);
    expect(v6.similarity).toBeUndefined();
    expect(v6.error).toBe("status 503, reference has 200");
    // A baseline cannot fix a status difference, so it is not requested.
    expect(r.baseline).toBeUndefined();
    expect(calls).toHaveLength(2);
  });

  it("matches identical cross-host redirects", async () => {
    const http = mockHttp(() => ok("", 301, { location: "https://www.host.test/" }));
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1"], ["2001:db8::1"]),
      http,
    );
    expect(r.ok).toBe(true);
    expect(r.match).toBe(true);
    expect(r.responses[0]!.location).toBe("https://www.host.test/");
  });

  it("does not match redirects to different targets", async () => {
    const http = mockHttp((o) =>
      ok("", 301, {
        location: o.address === "192.0.2.1" ? "https://host.test/en" : "https://host.test/fr",
      }),
    );
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1"], ["2001:db8::1"]),
      http,
    );
    expect(r.match).toBe(false);
    expect(r.responses[1]!.error).toBe(
      "Location https://host.test/fr, reference has https://host.test/en",
    );
  });

  it("does not match when one address redirects and the other answers 200", async () => {
    const http = mockHttp((o) =>
      o.address === "192.0.2.1" ? ok("") : ok("", 301, { location: "https://www.host.test/" }),
    );
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1"], ["2001:db8::1"]),
      http,
    );
    expect(r.match).toBe(false);
    expect(r.responses[1]!.error).toBe("status 301, reference has 200");
  });

  it("matches a small page with a per-request token through the baseline", async () => {
    const next = tokenPage();
    const { http, calls } = recordingHttp(() => ok(next()));
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1"], ["2001:db8::1"]),
      http,
    );
    const similarity = r.responses[1]!.similarity!;
    expect(similarity).toBeLessThan(0.9);
    expect(r.baseline).toBeDefined();
    expect(similarity).toBeGreaterThanOrEqual(r.baseline! - 0.02);
    expect(r.match).toBe(true);
    expect(r.ok).toBe(true);
    expect(calls).toEqual(["192.0.2.1", "2001:db8::1", "192.0.2.1"]);
  });

  it("still rejects a different small page when the baseline lowers the bar", async () => {
    const next = tokenPage();
    const other = page(1000, "parked");
    const http = mockHttp((o) => ok(o.address === "2001:db8::1" ? other : next()));
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1", "192.0.2.2"], ["2001:db8::1"]),
      http,
    );
    expect(r.baseline).toBeDefined();
    expect(r.responses.map((x) => x.match)).toEqual([true, true, false]);
    expect(r.responses[2]!.error).toMatch(/and below the baseline 0\.\d{4} minus 0\.02$/);
  });

  it("ignores a baseline below the floor", async () => {
    let n = 0;
    // The reference address returns a different page on every request.
    const http = mockHttp((o) =>
      ok(o.address === "192.0.2.1" ? page(1000, `random${n++}`) : page(1000, "site")),
    );
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1"], ["2001:db8::1"]),
      http,
    );
    expect(r.baseline).toBeLessThan(0.5);
    expect(r.match).toBe(false);
    expect(r.responses[1]!.error).toMatch(/\(baseline 0\.\d{4} is too low to use\)$/);
  });

  it("reports a failed baseline request", async () => {
    let refCalls = 0;
    const http = mockHttp((o) => {
      if (o.address === "192.0.2.1" && ++refCalls > 1) throw new Error("connection reset");
      return ok(page(1000, o.address));
    });
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1"], ["2001:db8::1"]),
      http,
    );
    expect(r.baseline).toBeUndefined();
    expect(r.errors).toContain(
      "192.0.2.1: second request for the baseline failed: connection reset",
    );
  });

  it("reports a baseline request that answers with another status", async () => {
    let refCalls = 0;
    const http = mockHttp((o) =>
      o.address === "192.0.2.1" && ++refCalls > 1 ? ok("busy", 503) : ok(page(1000, o.address)),
    );
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1"], ["2001:db8::1"]),
      http,
    );
    expect(r.baseline).toBeUndefined();
    expect(r.errors).toContain(
      "192.0.2.1: second request for the baseline returned status 503, reference has 200",
    );
  });

  it("applies the similarityThreshold option", async () => {
    const http = mockHttp((o) =>
      ok(o.address === "192.0.2.1" ? "hello world, how are you" : "hello world, who are you"),
    );
    const dns = dnsWith(["192.0.2.1"], ["2001:db8::1"]);
    const strict = await runSamenessCheck("host.test", opts({ similarityThreshold: 1 }), dns, http);
    const loose = await runSamenessCheck(
      "host.test",
      opts({ similarityThreshold: 0.25 }),
      dns,
      http,
    );
    // 7 of the 27 distinct 8-byte shingles are shared.
    expect(strict.responses[1]!.similarity).toBeCloseTo(7 / 27, 10);
    expect(strict.match).toBe(false);
    expect(strict.threshold).toBe(1);
    expect(loose.match).toBe(true);
    expect(loose.threshold).toBe(0.25);
  });

  it("reports truncated bodies", async () => {
    const http = mockHttp(() => ({ ...ok("abc"), truncated: true }));
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1"], ["2001:db8::1"]),
      http,
    );
    expect(r.responses.every((x) => x.truncated)).toBe(true);
  });

  it("still compares the IPv4 addresses when there is no IPv6 address", async () => {
    const http = mockHttp((o) => ok(o.address === "192.0.2.2" ? "wrong" : "right"));
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1", "192.0.2.2"], []),
      http,
    );
    expect(r.ok).toBe(false);
    expect(r.errors).toContain("no IPv6 address available");
    expect(r.responses).toHaveLength(2);
    expect(r.responses[1]!.match).toBe(false);
  });

  it("is not ok with a single address, even though it trivially matches itself", async () => {
    const http = mockHttp(() => ok("page"));
    const r = await runSamenessCheck("host.test", opts(), dnsWith(["192.0.2.1"], []), http);
    expect(r.match).toBe(true);
    expect(r.ok).toBe(false);
    expect(r.errors).toEqual(["no IPv6 address available"]);
  });

  it("captures DNS lookup errors", async () => {
    const dns = mockDns(() => {
      throw new Error("dns broken");
    });
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dns,
      mockHttp(() => ok("")),
    );
    expect(r.ok).toBe(false);
    expect(r.match).toBe(false);
    expect(r.reference).toBeUndefined();
    expect(r.responses).toEqual([]);
    expect(r.errors).toEqual([
      "A lookup: dns broken",
      "no IPv4 address available",
      "AAAA lookup: dns broken",
      "no IPv6 address available",
    ]);
  });

  it("reports a failed request per address", async () => {
    const http = mockHttp((o) => {
      if (o.address === "192.0.2.1") throw new Error("ipv4 down");
      return ok("page");
    });
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1"], ["2001:db8::1", "2001:db8::2"]),
      http,
    );
    expect(r.match).toBe(false);
    expect(r.reference).toBe("2001:db8::1");
    expect(r.responses[0]).toEqual({
      address: "192.0.2.1",
      family: "IPv4",
      match: false,
      error: "request failed: ipv4 down",
    });
    expect(r.errors).toEqual(["192.0.2.1 (IPv4): request failed: ipv4 down"]);
  });

  it("has no reference when every request fails", async () => {
    const http = mockHttp(() => {
      throw new Error("net down");
    });
    const r = await runSamenessCheck(
      "host.test",
      opts(),
      dnsWith(["192.0.2.1"], ["2001:db8::1"]),
      http,
    );
    expect(r.reference).toBeUndefined();
    expect(r.match).toBe(false);
    expect(r.errors.filter((e) => /request failed: net down/.test(e))).toHaveLength(2);
  });
});
