export interface RootTrustAnchorRef {
    keyTag: number;
    algorithm: number;
    digestType: number;
    digestHex: string;
}
export interface CheckOptions {
    url?: string;
    timeoutMs?: number;
    resolver?: string;
    /** Response body bytes read per request; longer bodies are compared on this prefix. */
    bodyLimit?: number;
    /**
     * Sameness check: the lowest body similarity, from 0 to 1, at which two responses count as
     * the same page. Default 0.9.
     */
    similarityThreshold?: number;
    trustAnchors?: readonly RootTrustAnchorRef[];
    /**
     * Scheme and host every redirect chain must end on, e.g. `https://www.example.com`; a full
     * URL is reduced to its origin. Default: the origin most chains end on.
     */
    canonicalOrigin?: string;
}
export interface ResolvedOptions {
    url: string;
    timeoutMs: number;
    resolver: string;
    bodyLimit: number;
    similarityThreshold: number;
    trustAnchors?: readonly RootTrustAnchorRef[];
    canonicalOrigin?: string;
}
export interface FamilyResult {
    addresses: string[];
    reachable: boolean;
    error?: string;
}
export interface IpResult {
    ok: boolean;
    errors: string[];
    ipv4: FamilyResult;
    ipv6: FamilyResult;
}
export interface NameserverEntry {
    name: string;
    ipv4: FamilyResult;
    ipv6: FamilyResult;
}
export interface NameserverResult {
    ok: boolean;
    errors: string[];
    nameservers: NameserverEntry[];
}
export interface SamenessResponse {
    address: string;
    family: "IPv4" | "IPv6";
    /** Absent when the request failed. */
    status?: number;
    /** The `Location` header of the final response, when it has one. */
    location?: string;
    /** Body bytes read, at most the `bodyLimit` option. */
    bodyBytes?: number;
    /** True when the body was longer than `bodyLimit` and only its start was compared. */
    truncated?: boolean;
    /**
     * Body similarity to the reference response, from 0 to 1. Absent for the reference itself,
     * for failed requests, and when the status or `Location` already differs.
     */
    similarity?: number;
    /** True when this address serves the same response as the reference address. */
    match: boolean;
    /** Why the request failed or why the response does not match the reference. */
    error?: string;
}
export interface SamenessResult {
    ok: boolean;
    errors: string[];
    url: string;
    /** The `similarityThreshold` that was applied. */
    threshold: number;
    /**
     * Similarity of the reference page to itself, from a second request to the reference
     * address. Only measured when a response falls below `threshold`; see the README.
     */
    baseline?: number;
    /** Address whose response the other addresses are compared to. */
    reference?: string;
    /** True when every address served the same response as the reference. */
    match: boolean;
    /** One entry per A and AAAA address, IPv4 first, in DNS answer order. */
    responses: SamenessResponse[];
}
export interface DnssecChainStep {
    zone: string;
    dsVerified: boolean;
    keysVerified: boolean;
}
export interface DnssecResult {
    ok: boolean;
    errors: string[];
    signed: boolean;
    chainValid: boolean;
    chain: DnssecChainStep[];
    /**
     * Set when the hostname, or a CNAME it leads to, is a signed CNAME into a zone without
     * DNSSEC. Everything up to that CNAME validates, but the addresses behind it are not
     * protected: DNSSEC calls this "insecure". `ok` and `chainValid` are then false and
     * `errors` says why. Common with CDNs such as Azure Front Door.
     */
    insecureCname?: {
        name: string;
        target: string;
    };
}
export interface CaaRecord {
    zone: string;
    flags: number;
    tag: string;
    value: string;
}
export interface CaaResult {
    ok: boolean;
    errors: string[];
    records: CaaRecord[];
    certIssuer?: string;
    matchedTag?: string;
}
export interface TlsaRecord {
    usage: number;
    selector: number;
    matchingType: number;
    data: string;
}
export interface DaneResult {
    ok: boolean;
    errors: string[];
    records: TlsaRecord[];
    matched: boolean;
    matchedRecord?: TlsaRecord;
}
export interface RedirectHop {
    url: string;
    /** IP address the request was sent to. */
    address: string;
    status: number;
    /** The `Location` header, as sent. */
    location?: string;
}
export interface RedirectChain {
    /** One of `http://apex/`, `http://www/`, `https://apex/`, `https://www/`. */
    startUrl: string;
    hops: RedirectHop[];
    /** URL of the last response that was fetched. */
    finalUrl?: string;
    finalStatus?: number;
    errors: string[];
    warnings: string[];
}
export interface RedirectFamilyResult {
    /** False when neither the apex nor the www name has an address in this family. */
    available: boolean;
    chains: RedirectChain[];
}
export interface RedirectResult {
    ok: boolean;
    errors: string[];
    warnings: string[];
    /** The hostname without a leading `www.`. */
    apex: string;
    /** The hostname with a leading `www.`. */
    www: string;
    /**
     * The names whose `http://` and `https://` entry points were checked: `apex` and `www`
     * when `apex` is a registrable domain per the Public Suffix List (ICANN section), such as
     * `example.com` or `example.co.uk`, else only the hostname.
     */
    hosts: string[];
    /**
     * The origin every chain should end on, such as `https://www.example.com`: the
     * `canonicalOrigin` option, else the origin most chains end on.
     */
    canonicalOrigin?: string;
    ipv4: RedirectFamilyResult;
    ipv6: RedirectFamilyResult;
}
export interface CheckResult {
    hostname: string;
    startedAt: string;
    durationMs: number;
    ip: IpResult;
    nameservers: NameserverResult;
    sameness: SamenessResult;
    dnssec: DnssecResult;
    caa: CaaResult;
    dane: DaneResult;
    redirects: RedirectResult;
}
