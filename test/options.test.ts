import { describe, expect, it } from "vitest";
import { normalizeHostname, resolveOptions } from "../src/options.ts";

describe("resolveOptions", () => {
  it("applies defaults when no options given", () => {
    const r = resolveOptions("example.com");
    expect(r.url).toBe("https://example.com/");
    expect(r.timeoutMs).toBe(5000);
    expect(r.resolver).toBe("1.1.1.1");
    expect(r.bodyLimit).toBe(1024 * 1024);
    expect(r.similarityThreshold).toBe(0.9);
  });

  it("respects supplied options", () => {
    const r = resolveOptions("example.com", {
      url: "https://example.com/health",
      timeoutMs: 1000,
      resolver: "9.9.9.9",
      bodyLimit: 1024,
      similarityThreshold: 0.95,
    });
    expect(r.url).toBe("https://example.com/health");
    expect(r.timeoutMs).toBe(1000);
    expect(r.resolver).toBe("9.9.9.9");
    expect(r.bodyLimit).toBe(1024);
    expect(r.similarityThreshold).toBe(0.95);
  });
});

describe("resolveOptions similarityThreshold", () => {
  it("accepts 0 and 1", () => {
    expect(resolveOptions("example.com", { similarityThreshold: 0 }).similarityThreshold).toBe(0);
    expect(resolveOptions("example.com", { similarityThreshold: 1 }).similarityThreshold).toBe(1);
  });

  it("throws outside 0 to 1", () => {
    for (const similarityThreshold of [-0.1, 1.5, Number.NaN]) {
      expect(() => resolveOptions("example.com", { similarityThreshold })).toThrow(
        /invalid similarityThreshold/,
      );
    }
  });
});

describe("resolveOptions canonicalOrigin", () => {
  it("is absent by default and normalized when given", () => {
    expect(resolveOptions("example.com").canonicalOrigin).toBeUndefined();
    expect(
      resolveOptions("example.com", { canonicalOrigin: "HTTPS://WWW.Example.com/en/" })
        .canonicalOrigin,
    ).toBe("https://www.example.com");
  });

  it("throws on an invalid canonicalOrigin", () => {
    expect(() => resolveOptions("example.com", { canonicalOrigin: "not a url" })).toThrow(
      /invalid canonicalOrigin/,
    );
    expect(() => resolveOptions("example.com", { canonicalOrigin: "ftp://example.com" })).toThrow(
      /invalid canonicalOrigin/,
    );
  });
});

describe("normalizeHostname", () => {
  it("lowercases, trims, strips trailing dot", () => {
    expect(normalizeHostname("  Example.COM.  ")).toBe("example.com");
  });

  it("throws on empty hostname", () => {
    expect(() => normalizeHostname("   ")).toThrow(/empty/);
  });
});
