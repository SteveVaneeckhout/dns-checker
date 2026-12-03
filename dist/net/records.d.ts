import type { DnsTransport } from "./dns.js";
/**
 * Queries `name` and returns the data of every answer of `type` whose data is a string
 * (addresses for A/AAAA, host names for NS). Answers of other types, such as CNAMEs
 * along the way, are skipped.
 */
export declare function stringRecords(dns: DnsTransport, type: "A" | "AAAA" | "NS", name: string): Promise<string[]>;
/**
 * Whether `name` is the apex of a DNS zone: the answer holds an SOA record owned by `name`
 * itself. A name inside a zone, or a CNAME, has none. Throws when the query fails.
 */
export declare function isZoneApex(dns: DnsTransport, name: string): Promise<boolean>;
