import type { DnsTransport } from "../net/dns.js";
import { type HttpTransport } from "../net/http.js";
import type { RedirectResult, ResolvedOptions } from "../types.js";
/** `example.com` and `www.example.com`, whichever of the two `hostname` is. */
export declare function apexAndWww(hostname: string): {
    apex: string;
    www: string;
};
/**
 * The names whose entry points are checked. A zone apex such as `example.com` (or its `www`
 * name) is checked together with the other one of the pair. Any other name, such as
 * `careers.example.com`, is checked alone: nobody expects a `www.careers.example.com`.
 */
export declare function redirectHosts(hostname: string, dns: DnsTransport, warnings: string[]): Promise<{
    apex: string;
    www: string;
    hosts: string[];
}>;
/** The entry points: http:// for each host, then https:// for each host. */
export declare function startUrls(hosts: readonly string[]): string[];
export declare function runRedirectCheck(hostname: string, opts: ResolvedOptions, dns: DnsTransport, http: HttpTransport): Promise<RedirectResult>;
