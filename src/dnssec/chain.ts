import { Buffer } from "node:buffer";
import type { Answer, DnskeyData, DsData, RecordType, RrsigData } from "dns-packet";
import type { DnsTransport } from "../net/dns.js";
import { computeDsDigest, computeKeyTag } from "./canonical.js";
import { ROOT_TRUST_ANCHORS, type RootTrustAnchor } from "./rootKeys.js";
import { verifyRrsig } from "./verify.js";
import { errorMessage } from "../util/errors.js";

export interface ChainValidationStep {
  zone: string;
  dsVerified: boolean;
  keysVerified: boolean;
}

/** A signed CNAME whose target is not in a signed zone. */
export interface InsecureCname {
  name: string;
  target: string;
}

export interface ChainResult {
  signed: boolean;
  chainValid: boolean;
  chain: ChainValidationStep[];
  errors: string[];
  /**
   * True when validation failed (a signature that does not verify, a failed lookup), as
   * opposed to records that are simply unsigned.
   */
  failed: boolean;
  /**
   * Set when the host's records validate up to a signed CNAME into a zone without DNSSEC:
   * DNSSEC's "insecure" state. The addresses behind it are not protected, so `chainValid` is
   * false, though `signed` and `failed` describe the zones up to the CNAME.
   */
  insecureCname?: InsecureCname;
  finalZoneDnskeys: DnskeyData[];
  finalZone: string;
}

interface RrsetWithSig<T = Answer> {
  rrset: T[];
  rrsig: RrsigData | undefined;
}

function pickRrset<T extends Answer["type"]>(
  packet: { answers?: Answer[] | undefined },
  type: T,
  name: string,
): RrsetWithSig<Extract<Answer, { type: T }>> {
  const all = packet.answers ?? [];
  const lname = name.toLowerCase().replace(/\.$/, "");
  const matches = all.filter(
    (a) => a.type === type && a.name.toLowerCase().replace(/\.$/, "") === lname,
  ) as Extract<Answer, { type: T }>[];
  const rrsig = all.find(
    (a) =>
      a.type === "RRSIG" &&
      a.name.toLowerCase().replace(/\.$/, "") === lname &&
      a.data.typeCovered === type,
  ) as Extract<Answer, { type: "RRSIG" }> | undefined;
  return { rrset: matches, rrsig: rrsig?.data };
}

function dsMatches(ds: DsData, ownerName: string, dnskey: DnskeyData): boolean {
  if (computeKeyTag(dnskey) !== ds.keyTag) return false;
  if (dnskey.algorithm !== ds.algorithm) return false;
  let digest: Buffer;
  try {
    digest = computeDsDigest(ownerName, dnskey, ds.digestType);
  } catch {
    return false;
  }
  return Buffer.compare(digest, ds.digest) === 0;
}

function findZoneCuts(host: string): string[] {
  const labels = host.split(".").filter((l) => l.length > 0);
  const zones: string[] = ["."];
  for (let i = 1; i <= labels.length; i++) {
    zones.push(labels.slice(-i).join("."));
  }
  return zones;
}

async function fetchDnskeys(
  dns: DnsTransport,
  zone: string,
): Promise<RrsetWithSig<Extract<Answer, { type: "DNSKEY" }>>> {
  const queryName = zone === "." ? "." : zone;
  const packet = await dns.query({ type: "DNSKEY", name: queryName, dnssec: true });
  return pickRrset(packet, "DNSKEY", queryName);
}

async function fetchDs(
  dns: DnsTransport,
  zone: string,
): Promise<RrsetWithSig<Extract<Answer, { type: "DS" }>>> {
  const packet = await dns.query({ type: "DS", name: zone, dnssec: true });
  return pickRrset(packet, "DS", zone);
}

const MAX_CNAME_DEPTH = 8;

/**
 * `secure`: the host's own record verifies (a CNAME it holds may still lead into an unsigned
 * zone, see `insecureCname`). `unsigned`: the record has no signature. `failed`: a signature
 * does not verify or a lookup failed.
 */
type LeafResult =
  | { status: "secure"; insecureCname?: InsecureCname }
  | { status: "unsigned" | "failed" };

async function validateLeaf(
  host: string,
  parentKeys: DnskeyData[],
  dns: DnsTransport,
  anchors: readonly RootTrustAnchor[],
  errors: string[],
  depth: number,
): Promise<LeafResult> {
  if (depth >= MAX_CNAME_DEPTH) {
    errors.push(`CNAME chain depth limit (${MAX_CNAME_DEPTH}) exceeded at ${host}`);
    return { status: "failed" };
  }
  let packet: { answers?: Answer[] | undefined };
  try {
    packet = await dns.query({ type: "A", name: host, dnssec: true });
  } catch (e) {
    errors.push(`A query for ${host}: ${errorMessage(e)}`);
    return { status: "failed" };
  }
  const cname = pickRrset(packet, "CNAME", host);
  if (cname.rrset.length > 0) {
    if (!cname.rrsig) {
      errors.push(`CNAME ${host} is unsigned`);
      return { status: "unsigned" };
    }
    const sigOk = verifyRrsig(cname.rrsig, cname.rrset as unknown as Answer[], parentKeys);
    if (!sigOk) {
      errors.push(`CNAME ${host} RRSIG did not verify`);
      return { status: "failed" };
    }
    const first = cname.rrset[0] as unknown as { data?: unknown } | undefined;
    const rawTarget = first?.data;
    if (typeof rawTarget !== "string") {
      errors.push(`CNAME ${host}: unparseable target`);
      return { status: "failed" };
    }
    const target = rawTarget.toLowerCase().replace(/\.$/, "");
    const targetResult = await validateChain(target, dns, anchors, depth + 1);
    if (targetResult.signed) {
      return targetResult.insecureCname
        ? { status: "secure", insecureCname: targetResult.insecureCname }
        : { status: "secure" };
    }
    if (targetResult.failed) {
      for (const e of targetResult.errors) errors.push(`(resolving ${target}) ${e}`);
      errors.push(`CNAME ${host} -> ${target}: target failed DNSSEC validation`);
      return { status: "failed" };
    }
    // The target is merely unsigned. That is not an error of this zone, whose CNAME verified,
    // and the target's own "is unsigned" messages are expected there, so they are dropped.
    return { status: "secure", insecureCname: { name: host, target } };
  }
  const a = pickRrset(packet, "A", host);
  if (a.rrset.length > 0) {
    if (!a.rrsig) {
      errors.push(`A ${host} is unsigned`);
      return { status: "unsigned" };
    }
    const sigOk = verifyRrsig(a.rrsig, a.rrset as unknown as Answer[], parentKeys);
    if (!sigOk) {
      errors.push(`A ${host} RRSIG did not verify`);
      return { status: "failed" };
    }
  }
  return { status: "secure" };
}

export async function validateChain(
  host: string,
  dns: DnsTransport,
  anchors: readonly RootTrustAnchor[] = ROOT_TRUST_ANCHORS,
  depth: number = 0,
): Promise<ChainResult> {
  const result: ChainResult = {
    signed: false,
    chainValid: false,
    chain: [],
    errors: [],
    failed: false,
    finalZoneDnskeys: [],
    finalZone: ".",
  };

  let rootKeys: DnskeyData[];
  try {
    const root = await fetchDnskeys(dns, ".");
    if (root.rrset.length === 0 || !root.rrsig) {
      result.errors.push("root DNSKEY RRset missing or unsigned");
      return result;
    }
    const rootKeyData = root.rrset.map((a) => a.data);
    // Decode each anchor digest once. Unlike Buffer.from(hex), Uint8Array.fromHex throws on
    // malformed hex, so a bad user-supplied anchor is reported instead of silently truncated.
    const anchorDigests = anchors.map((ta) => ({ ta, digest: Uint8Array.fromHex(ta.digestHex) }));
    const rootKsk = rootKeyData.find((k) =>
      anchorDigests.some(
        ({ ta, digest }) =>
          computeKeyTag(k) === ta.keyTag &&
          k.algorithm === ta.algorithm &&
          Buffer.compare(computeDsDigest(".", k, ta.digestType), digest) === 0,
      ),
    );
    if (!rootKsk) {
      result.errors.push("no root DNSKEY matches IANA trust anchor");
      return result;
    }
    const rootSigOk = verifyRrsig(
      root.rrsig,
      root.rrset.map((a) => ({ ...a, data: a.data }) as Answer),
      rootKeyData,
    );
    if (!rootSigOk) {
      result.errors.push("root DNSKEY RRSIG did not verify");
      return result;
    }
    rootKeys = rootKeyData;
    result.chain.push({ zone: ".", dsVerified: true, keysVerified: true });
  } catch (e) {
    result.errors.push(`root DNSKEY: ${errorMessage(e)}`);
    return result;
  }

  const zones = findZoneCuts(host).filter((z) => z !== ".");
  let parentKeys = rootKeys;
  let parentZone = ".";
  let lastValidatedZone = ".";

  for (const child of zones) {
    let ds: RrsetWithSig<Extract<Answer, { type: "DS" }>>;
    try {
      ds = await fetchDs(dns, child);
    } catch (e) {
      result.errors.push(`DS query for ${child}: ${errorMessage(e)}`);
      break;
    }
    if (ds.rrset.length === 0) {
      // no DS at this label — not a zone cut; keep going (parent stays the same)
      continue;
    }
    if (!ds.rrsig) {
      result.errors.push(`DS ${child} is unsigned`);
      break;
    }
    const dsOk = verifyRrsig(ds.rrsig, ds.rrset as unknown as Answer[], parentKeys);
    if (!dsOk) {
      result.errors.push(`DS ${child} RRSIG invalid under ${parentZone}`);
      break;
    }

    let dnskey: RrsetWithSig<Extract<Answer, { type: "DNSKEY" }>>;
    try {
      dnskey = await fetchDnskeys(dns, child);
    } catch (e) {
      result.errors.push(`DNSKEY query for ${child}: ${errorMessage(e)}`);
      break;
    }
    if (dnskey.rrset.length === 0 || !dnskey.rrsig) {
      result.errors.push(`DNSKEY for ${child} missing or unsigned`);
      break;
    }
    const childKeyData = dnskey.rrset.map((a) => a.data);
    const matched = childKeyData.some((k) => ds.rrset.some((d) => dsMatches(d.data, child, k)));
    if (!matched) {
      result.errors.push(`no DNSKEY for ${child} matches DS from parent`);
      break;
    }
    const keysSig = verifyRrsig(dnskey.rrsig, dnskey.rrset as unknown as Answer[], childKeyData);
    if (!keysSig) {
      result.errors.push(`DNSKEY ${child} RRSIG invalid`);
      break;
    }
    result.chain.push({ zone: child, dsVerified: true, keysVerified: true });
    parentKeys = childKeyData;
    parentZone = child;
    lastValidatedZone = child;
  }

  // Every error up to here is a validation failure; only the leaf can be merely unsigned.
  const chainFailed = result.errors.length > 0;
  let leaf: LeafResult = { status: "secure" };
  if (!chainFailed && result.chain.length > 1) {
    leaf = await validateLeaf(host, parentKeys, dns, anchors, result.errors, depth);
  }

  result.failed = chainFailed || leaf.status === "failed";
  result.signed = result.chain.length > 1 && leaf.status === "secure";
  if (leaf.status === "secure" && leaf.insecureCname) {
    const { name, target } = leaf.insecureCname;
    result.insecureCname = { name, target };
    // Only the name that was asked about reports it: a CNAME target validated along the way
    // hands `insecureCname` up instead, and the caller turns it into this one error.
    if (depth === 0) {
      result.errors.push(
        `CNAME ${name} -> ${target}: the target is not in a signed zone, so the addresses of ${host} are not protected by DNSSEC`,
      );
    }
  }
  // Valid means valid along the whole way to the addresses, so an insecure CNAME is not.
  result.chainValid = result.errors.length === 0 && result.signed && !result.insecureCname;
  result.finalZoneDnskeys = parentKeys;
  result.finalZone = lastValidatedZone;
  return result;
}

export async function verifyRecord(
  type: RecordType,
  name: string,
  dnskeys: DnskeyData[],
  dns: DnsTransport,
): Promise<{ verified: boolean; answers: Answer[]; error?: string }> {
  try {
    const packet = await dns.query({ type, name, dnssec: true });
    const got = pickRrset(packet, type as Answer["type"], name);
    if (got.rrset.length === 0) return { verified: false, answers: [], error: "no records" };
    if (!got.rrsig) return { verified: false, answers: got.rrset as Answer[], error: "no RRSIG" };
    const ok = verifyRrsig(got.rrsig, got.rrset as Answer[], dnskeys);
    return { verified: ok, answers: got.rrset as Answer[] };
  } catch (e) {
    return { verified: false, answers: [], error: errorMessage(e) };
  }
}
