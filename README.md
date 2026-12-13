# dns-checker

A TypeScript / Node.js library that runs eight DNS-related health checks against
a website's hostname:

1. Is IPv4 and IPv6 available?
2. Are the nameservers available over IPv4 and IPv6?
3. Is the website the same on IPv4 and IPv6, at every address?
4. Is the domain signed with DNSSEC?
5. Is the DNSSEC signature valid (local chain validation from the IANA root
   trust anchors — no resolver is trusted)?
6. Is there a CAA record and is it valid against the served certificate?
7. Is there a TLSA record and does the DANE fingerprint match the served
   certificate?
8. Do `http://` and `https://`, with and without `www`, all redirect correctly
   to one canonical HTTPS origin?

ESM only. Requires Node `>=26.13.0`.

## Install

This package is not on npm. Install it from GitHub, pinned to a release tag:

```sh
npm install "github:SteveVaneeckhout/dns-checker#semver:^4.0.0"
```

npm 12 and newer refuse git dependencies by default. Allow the ones listed in your project's own `package.json` with this line in the project's `.npmrc`:

```ini
allow-git=root
```

## Quick start

```ts
import { checkDomain } from "dns-checker";

const result = await checkDomain("example.com");
console.log(JSON.stringify(result, null, 2));
```

`checkDomain` runs six checks in parallel (ip, nameservers, sameness, dnssec,
caa, redirects) and the DANE check after DNSSEC has been evaluated (DANE
requires a valid DNSSEC chain). The DNSSEC check answers questions 4 and 5.

## API

### `checkDomain(host, options?, transports?)`

Runs every check. Returns:

```ts
interface CheckResult {
  hostname: string;
  startedAt: string; // ISO timestamp
  durationMs: number;
  ip: IpResult; // A/AAAA presence + TLS reachability
  nameservers: NameserverResult; // NS dual-stack reachability
  sameness: SamenessResult; // every A/AAAA address serves the same response
  dnssec: DnssecResult; // signed + chain validity + chain steps (+ insecure CNAME)
  caa: CaaResult; // records + cert issuer match
  dane: DaneResult; // TLSA + cert match
  redirects: RedirectResult; // http/https × apex/www redirect chains, per IP family
}
```

Each individual check is also exported:

```ts
import {
  checkIp,
  checkNameservers,
  checkSameness,
  checkDnssec,
  checkCaa,
  checkDane,
  checkRedirects,
} from "dns-checker";
```

### `CheckOptions`

```ts
interface CheckOptions {
  url?: string; // default: `https://${hostname}/`
  timeoutMs?: number; // per-query / per-socket timeout, default 5000
  resolver?: string; // recursive resolver IP, default "1.1.1.1"
  bodyLimit?: number; // response body bytes read per request, default 1 MiB
  similarityThreshold?: number; // sameness: lowest body similarity that counts as the same page, 0–1, default 0.9
  trustAnchors?: readonly RootTrustAnchorRef[]; // override IANA roots (testing)
  canonicalOrigin?: string; // scheme + host every redirect chain must end on; default: the most common one
}
```

### `CheckTransports`

For tests or custom networking, the underlying transports can be injected:

```ts
import { checkDomain, type CheckTransports } from "dns-checker";

const transports: CheckTransports = {
  dns: myDnsTransport, // satisfies DnsTransport
  tls: myTlsTransport, // satisfies TlsTransport
  http: myHttpTransport, // satisfies HttpTransport
};

await checkDomain("example.com", undefined, transports);
```

A custom `TlsTransport.handshake()` result must be `Disposable`: the checks hold it with
`using`, and `[Symbol.dispose]()` should close the socket.

## What each check actually does

| Check       | Wire calls                                                                                                                                                                                                                                    |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ip          | Resolve A + AAAA, then TLS handshake to each on port 443 to confirm reachability.                                                                                                                                                             |
| nameservers | Resolve NS for the apex, then SOA-probe each NS on UDP/53 over both v4 and v6.                                                                                                                                                                |
| sameness    | Resolve A + AAAA, send HTTP/1.1 GET to every address, then compare status, `Location` and a Jaccard byte-shingle body similarity against a reference response.                                                                                |
| dnssec      | Walk root → … → apex with the DO bit set, verify every RRSIG locally with `node:crypto`.                                                                                                                                                      |
| caa         | Tree-walk CAA per RFC 8659, fetch the leaf cert, match issuer against the CAA tag.                                                                                                                                                            |
| dane        | Require a secure DNSSEC result for the host, query TLSA at `_443._tcp.<host>`, verify it, match against the served cert.                                                                                                                      |
| redirects   | Resolve A + AAAA for the apex and `www` (or only the name, when it is not a registrable domain), then for each family GET each name over HTTP and HTTPS (HTTP on port 80, HTTPS on 443) and follow every redirect by hand, also across hosts. |

### Redirects

The redirect check first decides which names to request. It strips a leading
`www.` from the hostname and looks the rest up in the ICANN section of the
[Public Suffix List](https://publicsuffix.org/) (through
[`tldts-icann`](https://github.com/remusao/tldts)), without a DNS query:

- **A registrable domain**, such as `example.com` or `example.co.uk`, is what
  its owner registered. Visitors type it with and without `www`, so the check
  pairs it with `www.example.com`, whichever of the two you pass, and requests
  four entry points:
  - `http://example.com/`
  - `http://www.example.com/`
  - `https://example.com/`
  - `https://www.example.com/`
- **Any other name**, such as `careers.example.com`, is checked alone, at
  `http://careers.example.com/` and `https://careers.example.com/`. Nobody
  expects a `www.careers.example.com`, also not when `careers.example.com` is
  a DNS zone of its own. Names under a private suffix, such as
  `user.github.io`, IP addresses and single-label names are checked alone too.

A TLD the list does not know yet counts as a public suffix, so
`example.newtld` is still paired. The list comes with the `tldts-icann`
package, so a dependency update can change the outcome for a newly listed
suffix. The names the check requested are in `hosts`.

It follows each chain one response at a time, up to 9 redirects, and records
every hop (`url`, `address`, `status`, `location`). It does this separately
over IPv4 and IPv6, because the two can be served by different machines. A
family where neither name has an address is marked `available: false` and
skipped; reporting that is the ip check's job.

The check judges scheme and host, not paths. The canonical origin is the
`canonicalOrigin` option (a full URL is reduced to its origin), or else the
origin most chains end on (ties go to HTTPS). For a site whose canonical origin
is `https://www.example.com`, three of the four entry points redirect and only
`https://www.example.com/` answers without moving to another origin.

Redirects within one origin are the site's own business and are neither errors
nor warnings, whatever their status: `https://www.example.com/` → 302 → `/en/`
is a language redirect, not a broken setup. The page a chain finally ends on
must still answer 2xx.

**Errors** (`ok` is `false`):

- a chain ends on another origin than the canonical one, for example both
  `https://example.com/` and `https://www.example.com/` serve the page
- a chain ends in a non-2xx status, loops, takes more than 9 redirects, or a
  request fails
- a temporary redirect (302, 303, 307) to another scheme or host, where a
  permanent one (301, 308) belongs
- a redirect from HTTPS back to HTTP
- a redirect without a usable `Location` header
- for a registrable domain, a name without an address in a family the other name has
- a canonical origin that is not HTTPS

**Warning** (`ok` is unaffected): an `http://` entry point whose first redirect
is not to `https://` on the same host, such as `http://example.com/` →
`https://www.example.com/`. Browsers then never see the HSTS header for
`example.com`, and HSTS preload requires that redirect.

Each error and warning names the URL it is about and is listed once, with the
families that saw it, even when several chains pass the same redirect:

- `[IPv4, IPv6] http://www.example.com/ redirects with a temporary 307; …`
- `[IPv6] https://example.com/ ends at https://example.com/, not on https://www.example.com`

Each chain's own `errors` and `warnings` still list everything for that chain.

### Sameness

The sameness check asks whether every address the hostname resolves to serves
the same site. It requests the URL from **every** A and AAAA address, not just
one per family: a single misconfigured record among several (one of the four
GitHub Pages addresses pointing somewhere else, say) breaks the site for a
random share of visitors and is easy to miss.

Each request goes straight to the address, with the hostname in SNI and the
`Host` header. It follows up to 5 redirects that stay on the same host and
reads at most `bodyLimit` bytes of the body. Certificates are not verified;
that is the ip and DANE checks' job.

**Reference.** The responses are compared to one reference response: the one
most other responses agree with, so one wrong address is reported as the odd
one out instead of making the others look wrong. Ties go to the first IPv4
address. `reference` holds its address.

**Comparison.** A response matches the reference when:

1. the status is the same,
2. the `Location` header is the same (or absent on both), and
3. the body similarity is at least `similarityThreshold` (default 0.9).

Body similarity is a Jaccard index over 8-byte shingles, from 0 (nothing in
common) to 1 (identical). Responses with another status or `Location` don't
match, and their bodies are not compared.

**Baseline.** Small or dynamic pages can differ from themselves. One
per-request CSRF token costs about 15% similarity in a 1 KB page and 4% in a
5 KB page. When a response falls below the threshold, the check requests the
reference address a second time and stores the similarity of the two
reference responses as `baseline`. A response then also matches when its
similarity is at least `baseline − 0.02`. A baseline below 0.52 is ignored, so
the bar never drops below 0.5. A completely different page scores under 0.1.

```ts
interface SamenessResult {
  ok: boolean; // match, and no errors
  errors: string[];
  url: string;
  threshold: number; // the similarityThreshold that was applied
  baseline?: number; // only measured when a response fell below the threshold
  reference?: string; // address the others are compared to
  match: boolean; // every address served the same response as the reference
  responses: {
    address: string;
    family: "IPv4" | "IPv6";
    status?: number; // absent when the request failed
    location?: string;
    bodyBytes?: number;
    truncated?: boolean; // body longer than bodyLimit; only its start was compared
    similarity?: number; // to the reference; absent for the reference itself
    match: boolean;
    error?: string; // why the request failed or the response doesn't match
  }[];
}
```

`errors` lists every failed request and every mismatch, prefixed with the
address and family, for example
`2001:db8::1 (IPv6): body similarity 0.0412 is below the threshold 0.9000`.
A hostname without an IPv4 or without an IPv6 address is not `ok`, but its
addresses in the other family are still compared with each other.

### DNSSEC

The library performs **local** DNSSEC chain validation: it queries DNSKEY, DS,
and RRSIG records via the configured recursive resolver, then verifies each
signature against the parent zone's DNSKEY using Node's crypto primitives. The
root key is anchored against the published IANA trust anchors (KSK-2017 and
KSK-2024). The resolver is **not** trusted to set the AD flag.

Supported DNSKEY algorithms: 8 (RSA/SHA-256), 10 (RSA/SHA-512),
13 (ECDSA P-256/SHA-256), 14 (ECDSA P-384/SHA-384), 15 (Ed25519).
Older algorithms (5/7 RSA/SHA-1) are explicitly not supported.

**CNAMEs.** When the hostname is a CNAME, the check verifies the CNAME's
signature and then validates its target the same way, following up to 8
CNAMEs. The chain must be valid all the way to the addresses. Two cases fail:

- **The target fails validation**, for example a signature that doesn't
  verify. The errors from validating the target are listed, prefixed with
  `(resolving <target>)`.
- **The target is in a zone without DNSSEC.** DNSSEC calls this state
  _insecure_. It is common with CDNs: a signed `www.example.com` can be a
  CNAME into Azure Front Door's unsigned `azurefd.net`. Every signature up
  to the CNAME verifies, but the hostname's addresses are not protected. The
  check reports `ok` and `chainValid` as `false`, `signed` as `true`
  (the hostname's own zone is signed), the CNAME that leaves the signed
  zones in `insecureCname` as `{ name, target }`, and one error:
  `CNAME www.example.com -> ….azurefd.net: the target is not in a signed zone, so the addresses of www.example.com are not protected by DNSSEC`.

The DANE check refuses an insecure hostname with its own error, because TLSA
records only apply when the addresses themselves are secure (RFC 7671 §7).

### CAA

The check first finds the certificate name that covers the hostname, using the
certificate's DNS subjectAltNames (or the subject CN when it has none). An exact
name wins over a wildcard:

- **Exact name** (`www.example.com` for `www.example.com`): the CAA search
  starts at the hostname and walks up.
- **Wildcard** (`*.example.com` for `www.example.com`): the search starts at
  the parent, `example.com`, as the CA's did (RFC 8659 §3). CAA records on
  `www.example.com` itself don't apply.
- **No covering name**: the check falls back to the subject CN, searches from
  the hostname, and adds an error saying so.

It then picks the CAA records that apply, following RFC 8659:

- Tags match case-insensitively, so `Issue` and `ISSUEWILD` count.
- An exact name is checked against the `issue` records only.
- A wildcard name is checked against the `issuewild` records when there are
  any, and those replace `issue` entirely: with `issue "letsencrypt.org"` and
  `issuewild ";"`, a wildcard certificate from Let's Encrypt is **not**
  permitted. Without `issuewild`, `issue` applies.
- When no record applies (for example only `iodef`, or only `issuewild` for an
  exact name), CAA does not restrict issuance and the check passes.

Finally it maps each applicable CAA identifier to the CA that publishes it and
looks for that CA in the certificate issuer. The built-in table covers the CAA
identifiers of about 35 CAs, including every identifier a CA publishes (for
example `amazon.com`, `amazontrust.com`, `awstrust.com` and `amazonaws.com` for
Amazon) and the brand and reseller names its certificates carry (GeoTrust,
RapidSSL, Thawte for DigiCert; ZeroSSL, GoGetSSL, InCommon for Sectigo).
**Unknown CA tags produce a clear error rather than silently passing** — that
way a CAA policy referring to a CA the library doesn't know about is surfaced
(`unknown CA tag: …` in `errors`), not silently treated as success.

## Upgrading from 3.x

Version 4 changes the sameness check and one option:

- `bodyHashLimit` is now `bodyLimit`.
- `SamenessResult` lists one entry per address in `responses`; `ipv4Address`,
  `ipv6Address`, `ipv4Hash`, `ipv6Hash` and the top-level `similarity` are
  gone.
- `match` is now set for every status, and `ok` is `false` when the
  addresses don't serve the same response. In 3.x, `ok` only meant the check
  ran without errors.

## Limitations / non-goals

- The IPv4/IPv6 reachability probe uses a TLS handshake on 443. Hostnames that
  only serve plaintext HTTP report unreachable.
- The sameness check follows redirects only within the same host. A redirect to
  another host is compared as a response of its own (status and `Location`),
  not followed.
- DNSSEC validates only modern algorithms (8, 10, 13, 14, 15). Zones using
  RSA/SHA-1 (algorithms 5/7) are reported as unsupported.
- CAA tag matching uses a built-in table of common CAs. PRs welcome to extend.

## Manual verification

These domains are useful for poking at the library by hand. They are intentionally
not used in the test suite (which mocks all transports):

| Domain                | Exercises                                         |
| --------------------- | ------------------------------------------------- |
| `internet.nl`         | Dual-stack, DNSSEC, CAA — a real production site. |
| `internetsociety.org` | Has TLSA records — exercises DANE happy path.     |
| `dnssec-failed.org`   | Intentionally broken DNSSEC.                      |

```ts
import { checkDomain } from "dns-checker";

const r = await checkDomain("internet.nl");
console.dir(r, { depth: null });
```

## Scripts

- `npm run build` — compile to `dist/`.
- `npm test` — run vitest.
- `npm run test:coverage` — coverage report. The build fails below 90% lines,
  80% branches, 90% functions and 85% statements; actual coverage is higher
  (about 97% of statements).
- `npm run typecheck` — `tsc --noEmit`.
- `npm run lint` — oxlint.
- `npm run fmt` / `fmt:check` — oxfmt.

## License

MIT — see `LICENSE`.
