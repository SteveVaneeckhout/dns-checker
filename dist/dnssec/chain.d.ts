import type { Answer, DnskeyData, RecordType } from "dns-packet";
import type { DnsTransport } from "../net/dns.js";
import { type RootTrustAnchor } from "./rootKeys.js";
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
export declare function validateChain(host: string, dns: DnsTransport, anchors?: readonly RootTrustAnchor[], depth?: number): Promise<ChainResult>;
export declare function verifyRecord(type: RecordType, name: string, dnskeys: DnskeyData[], dns: DnsTransport): Promise<{
    verified: boolean;
    answers: Answer[];
    error?: string;
}>;
