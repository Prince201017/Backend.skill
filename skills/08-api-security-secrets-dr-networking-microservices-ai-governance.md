# Module 08: Deep API Security, Transport-Pinned SSRF Defense, CIDR Proxy Trust, KMS Secrets & Data Governance

This module remediates the Node.js `fetch()` / Undici vs. `https.Agent` DNS-pinning mismatch, provides a complete **DNS-rebinding-proof HTTPS requester and Undici connect-lookup pin** with redirect re-validation, response-size cutoffs, and header stripping, replaces blind proxy-hop counting with **CIDR-verified `X-Forwarded-For` traversal**, and covers KMS/Vault envelope encryption and HMAC hash-chained audit logs.

---

## 1. Threat Model, Trust Boundaries & Technical Reality of Node.js `fetch()`

| Control | Technical Vulnerability / Reality | Enforcement Location | Failure Behavior |
| :--- | :--- | :--- | :--- |
| **SSRF & DNS Rebinding (`executePinnedSafeHttpsRequest` / `createPinnedUndiciConnectLookup`)** | **Critical Node.js Reality**: Node's built-in `globalThis.fetch()` uses **Undici**, which **completely ignores `https.Agent`**! Passing an `https.Agent` to `fetch()` does not pin DNS and leaves `fetch()` vulnerable to `TTL=0` DNS rebinding. Furthermore, mixed public/private DNS responses or unvalidated `301`/`302` redirects bypass single-hop checks. | Outbound HTTP client transport layer (`https.request` with `agent` OR Undici `Agent({ connect: { lookup } })`). | Resolves all A/AAAA records once, rejects if **any** record is non-global/private, pins socket connection to the validated IP, strips sensitive headers on cross-origin redirects, re-validates every redirect hop (`maxRedirects = 3`), and aborts if response exceeds `maxResponseBytes`. |
| **Client IP Extraction (`extractTrustedClientIpByCidr`)** | Counting a fixed `trustedProxyHopCount` blindly trusts `X-Forwarded-For` even when an attacker connects directly to the server or when CDN/WAF hop counts vary. | HTTP ingress boundary starting from `socket.remoteAddress`. | Only inspects `X-Forwarded-For` if `socketRemoteAddress` is inside `trustedProxyCidrs`; walks right-to-left until the first non-trusted IP; fails closed to `socketRemoteAddress` on malformed entries. |

---

## 2. Remediated SSRF & DNS-Rebinding Defense (IPv4/IPv6 Classification, Pinned Transport & Redirect Re-Validation)

> **Authoritative Implementation**: `src/modules/mod08-api-security-ssrf-crypto.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { parseIpv6Hextets, isPrivateOrReservedIp, isAmbiguousIpv4Hostname, resolveAndPinSafeTarget, executePinnedSafeHttpsRequest } from "../src/modules/mod08-api-security-ssrf-crypto.ts";
import type { DnsResolverFn } from "../src/modules/mod08-api-security-ssrf-crypto.ts";
// Authoritative symbols exported from src/modules/mod08-api-security-ssrf-crypto.ts
export { parseIpv6Hextets, isPrivateOrReservedIp, isAmbiguousIpv4Hostname, resolveAndPinSafeTarget, executePinnedSafeHttpsRequest };
```

### Proxy & Network-Level Egress Controls
- **Outbound Proxy Warning (`HTTP_PROXY` / `HTTPS_PROXY`)**: If your runtime routes outbound requests through a corporate HTTP proxy, the proxy resolves DNS on its side unless configured otherwise. Enforce SSRF IP blocklists on the outbound proxy itself (e.g., Envoy / Squid ACLs) and apply VPC Egress Firewall rules blocking outbound connections from application subnets to RFC 1918 and `169.254.169.254/32`.

---

## 3. Remediated Proxy IP Extraction (`extractTrustedClientIpByCidr`)

### Why Fixed Proxy-Hop Counts Are Vulnerable
Counting `chain.length - trustedProxyHopCount` without verifying that `socketRemoteAddress` and intermediate hops actually belong to your trusted proxy CIDRs allows an attacker who connects directly to the service (or through a different ingress path) to spoof `X-Forwarded-For`!

> **Authoritative Implementation**: `src/modules/mod08-api-security-ssrf-crypto.ts` (Section Implementation #2 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { normalizeDualStackIp, isIpInCidr, isTrustedProxyIp, extractTrustedClientIpByCidr } from "../src/modules/mod08-api-security-ssrf-crypto.ts";
// Authoritative symbols exported from src/modules/mod08-api-security-ssrf-crypto.ts
export { normalizeDualStackIp, isIpInCidr, isTrustedProxyIp, extractTrustedClientIpByCidr };
```

---

## 4. Anti-Prototype-Pollution Input Sanitizer & Serialized Keyed HMAC Audit Chain (`DEVIL-11` Hardened)

> **Authoritative Implementation**: `src/modules/mod08-api-security-ssrf-crypto.ts` (Section Implementation #3 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { sanitizeUntrustedJsonInput, computeAuditChainHash } from "../src/modules/mod08-api-security-ssrf-crypto.ts";
// Authoritative symbols exported from src/modules/mod08-api-security-ssrf-crypto.ts
export { sanitizeUntrustedJsonInput, computeAuditChainHash };
```

---

## 5. Verification & Test Requirements

1. **SSRF Private IPv4, IPv6, Mapped IPv6, Mixed DNS & DNS Rebinding Tests (`TEST-14`, `TEST-15`, `TEST-16`)**:
   - Assert `isPrivateOrReservedIp` blocks `127.0.0.1`, `10.0.0.1`, `169.254.169.254`, `::1`, `fe80::1`, `::ffff:169.254.169.254`, `::ffff:7f00:1`, `64:ff9b::a9fe:a9fe`, `2001:0000::1`, and `100::1`.
   - Assert `resolveAndPinSafeTarget` rejects a domain that returns mixed public + private DNS records (`['93.184.216.34', '127.0.0.1']`).
   - Assert `executePinnedSafeHttpsRequest` connects strictly to the pinned IP from the initial resolution without performing a second DNS lookup.
2. **Redirect-Based SSRF, Non-HTTPS Scheme, Port & Oversized Response Tests (`TEST-17`)**:
   - Assert that an HTTPS endpoint returning `302 Location: https://internal.example.com/` (resolving to `10.0.0.5` or `http://example.com/`) is blocked during redirect re-validation.
   - Assert that responses exceeding `maxResponseBytes` or ports other than `443` fail closed.
3. **CIDR Proxy IP Extraction Tests**:
   - Assert that if `socketRemoteAddress` is `198.51.100.25` (outside `trustedProxyCidrs: ['10.0.0.0/8']`), `X-Forwarded-For: 1.2.3.4` is ignored and `198.51.100.25` is returned.
   - Assert that malformed `X-Forwarded-For: 1.2.3.4, not-an-ip, 10.0.1.5` throws `MALFORMED_X_FORWARDED_FOR_CHAIN`.

### Authoritative References
- **OWASP Server-Side Request Forgery Prevention Cheat Sheet**: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- **Node.js `https.request` & `net.Socket` Lookup Documentation**: https://nodejs.org/api/https.html#httpsrequesturl-options-callback
- **IANA IPv4 & IPv6 Special-Purpose Address Registries**: https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml
