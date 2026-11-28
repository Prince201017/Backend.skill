# Module 10: Omnichannel Notifications, Email, SMS & Messaging Security

## 1. Scope & Threat Model

This module establishes the architecture and security controls for transactional and bulk notifications across **Email** (SES, Postmark, SendGrid, Resend), **SMS / WhatsApp** (Twilio, MessageBird), **Push Notifications** (FCM, APNs, WebPush), and **In-App Notification Centers**.

### Trust Boundaries & Failure Modes
1. **SMS / Toll-Fraud Budget Exhaustion (Reserve vs. Commit/Release)**:
   - *Vulnerability*: Unconditionally deducting a tenant's SMS spend budget (`spentCents += estimatedCostCents`) before calling the provider causes permanent budget loss when a message is rejected pre-acceptance (e.g., invalid recipient, local validation error, or deterministic `400 Bad Request` / `422 Unprocessable Entity` from the provider). Conversely, checking budget without reserving it allows concurrent requests to race past the tenant's spend cap.
   - *Enforcement*: Implement a 3-phase **Reserve -> Commit / Release** atomic state machine (`reserveSmsQuotaAndBudgetAtomically`, `commitSmsBudgetReservation`, `releaseSmsBudgetReservationOnPreAcceptanceFailure`).
2. **Provider Acceptance vs. Terminal Handset/Inbox Delivery**:
   - *Vulnerability*: Treating a `200 OK` / `202 Accepted` response from Twilio, SES, or SendGrid as proof that the user received the message (`DELIVERED`), or failing over to a secondary provider on an ambiguous `502`/`504` response and double-sending an OTP or invoice.
   - *Enforcement*: Model `ACCEPTED_BY_PROVIDER` separately from terminal `DELIVERED` / `BOUNCED` / `UNDELIVERED` states updated via signed provider status webhooks.
3. **HTTP `502` / `503` / `504` Ambiguous Post-Write Failover Contradiction**:
   - *Vulnerability*: Treating `502 Bad Gateway`, `504 Gateway Timeout`, or post-write `503 Service Unavailable` as safe for immediate multi-provider failover causes duplicate messages when the primary provider already accepted the request upstream.
   - *Enforcement*: Classify pre-connection errors (`ECONNREFUSED`, DNS failure, pre-TLS reset) as `SAFE_PRE_SEND_FAILOVER`, and classify `502`, `504`, `ETIMEDOUT`, and post-write `503` strictly as `AMBIGUOUS_POST_WRITE` requiring provider status query or idempotency reconciliation before any retry or failover.
4. **Recipient Verification, Channel Eligibility & Consent / Opt-Out Enforcement**:
   - *Enforcement*: Before reserving budget or dispatching any message, verify that the recipient address/phone belongs to the target user/tenant (`verified === true` for security-critical or transactional SMS), the channel is enabled for the template category, and the recipient has not opted out (`STOP` / RFC 8058 `List-Unsubscribe-Post`) unless the message is a mandatory security/legal notice permitted by law.

---

## 2. Atomic SMS Budget Reservation (`Reserve -> Commit / Release`) & Recipient Consent Guard

> **Authoritative Implementation**: `src/modules/mod10-omnichannel-notifications.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { validateRecipientAndConsent } from "../src/modules/mod10-omnichannel-notifications.ts";
import type { NotificationClassification, DeliveryLifecycleStatus, RecipientChannelProfile, SmsBudgetReservationRecord, SmsQuotaBudgetStore } from "../src/modules/mod10-omnichannel-notifications.ts";
// Authoritative symbols exported from src/modules/mod10-omnichannel-notifications.ts
export { validateRecipientAndConsent };
```

---

## 3. Provider Failover Classification & Ambiguous Write Handling (`DEVIL-18` Remediated)

> **Authoritative Implementation**: `src/modules/mod10-omnichannel-notifications.ts` (Section Implementation #2 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { classifyNotificationProviderFailure, dispatchSmsWithBudgetAndFailover, reconcileStaleSmsBudgetReservations } from "../src/modules/mod10-omnichannel-notifications.ts";
import type { ProviderFailureCategory, ProviderSendAttemptError, SmsProviderAdapter } from "../src/modules/mod10-omnichannel-notifications.ts";
// Authoritative symbols exported from src/modules/mod10-omnichannel-notifications.ts
export { classifyNotificationProviderFailure, dispatchSmsWithBudgetAndFailover, reconcileStaleSmsBudgetReservations };
```

---

## 4. Email Header Injection Defense & Strict Context Template Escaping

- **CRLF Header Guard**: Every `To`, `Cc`, `Bcc`, `Subject`, `Reply-To`, and custom header value MUST reject `\r`, `\n`, `%0a`, `%0d`, and null bytes (`\0`).
- **Context-Aware HTML Escaping**: Never concatenate user fields (`firstName`, `organizationName`, `invoiceMemo`) into HTML templates without escaping `&`, `<`, `>`, `"`, `'`, and `` ` ``. URLs injected into `href` attributes must be parsed with `new URL()` and restricted to `https:` (never `javascript:` or `data:`).
- **Authenticated Domain Alignment**: Enforce SPF (`-all`), DKIM (2048-bit RSA), and DMARC (`p=reject; pct=100`).

> **Authoritative Implementation**: `src/modules/mod10-omnichannel-notifications.ts` (Section Implementation #3 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { validateSafeEmailHeaderValue, escapeHtmlEmailValue, validateSafeEmailHrefUrl } from "../src/modules/mod10-omnichannel-notifications.ts";
// Authoritative symbols exported from src/modules/mod10-omnichannel-notifications.ts
export { validateSafeEmailHeaderValue, escapeHtmlEmailValue, validateSafeEmailHrefUrl };
```
