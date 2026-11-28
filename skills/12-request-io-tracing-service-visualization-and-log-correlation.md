# Module 12: Request I/O Tracing, Service Visualization & Log Correlation

## 1. Scope & Threat Model

This module defines the end-to-end telemetry, W3C Trace Context propagation (`traceparent`), AsyncLocalStorage context management, and bounded I/O envelope serialization required for distributed backend observability and visual flow inspection.

### Trust Boundaries & Failure Modes
1. **Unbounded Trace / Hop Envelope Memory Exhaustion**:
   - *Vulnerability*: Checking `Buffer.byteLength <= 32768` only on individual hop payloads (`recordHop`) while allowing `exportCorrelatedTraceEnvelope()` to accumulate hundreds of hops into a multi-megabyte JSON payload causes OOM crashes or log-ingestion pipeline drops.
   - *Enforcement*: Enforce the strict `MAX_ENVELOPE_BYTES = 32_768` (32 KB) budget on **both** individual hop payloads and the serialized full trace envelope (`exportCorrelatedTraceEnvelope()`), deterministically truncating excess hop previews if the aggregate envelope approaches 32 KB.
2. **Secret Leakage in Correlated I/O Envelopes**:
   - *Vulnerability*: Recording request/response headers or body previews in trace spans without comprehensive secret key and value redaction leaks `passwordHash`, `x-api-key`, `Authorization: Bearer ...`, `clientSecret`, `refreshToken`, PEM private keys, and credit card PANs into observability stores.
   - *Enforcement*: Pass all headers, query params, and payload previews through `redactTraceEnvelopeSecrets()` before storing or exporting any span.
3. **Concurrent Span Context Mutation (`store.activeSpanId` Race Condition)**:
   - *Vulnerability*: Mutating `store.activeSpanId = spanId` in place inside an `AsyncLocalStorage` store object shared across concurrent `Promise.all()` branches corrupts parent-child span relationships (`parentSpanId` points to a sibling branch instead of the true parent).
   - *Enforcement*: Never mutate `AsyncLocalStorage` store properties in place. Always create an immutable child context via `traceStorage.run({ ...parentStore, activeSpanId: newSpanId }, fn)`.

---

## 2. Immutable `AsyncLocalStorage` Trace Context, Comprehensive Redaction & 32 KB Bounded Envelopes

> **Authoritative Implementation**: `src/modules/mod12-request-io-tracing.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { MAX_HOP_PAYLOAD_BYTES, MAX_TRACE_ENVELOPE_BYTES, MAX_IN_MEMORY_TRACE_HOPS, isSensitiveTraceKey, truncateUtf8ToMaxBytes, redactTraceEnvelopeSecrets, runInRootTraceContext, executeTracedHop, exportCorrelatedTraceEnvelope } from "../src/modules/mod12-request-io-tracing.ts";
import type { TraceHopSpan, SharedTraceBuffer, ImmutableTraceContextStore, CorrelatedTraceEnvelope } from "../src/modules/mod12-request-io-tracing.ts";
// Authoritative symbols exported from src/modules/mod12-request-io-tracing.ts
export { MAX_HOP_PAYLOAD_BYTES, MAX_TRACE_ENVELOPE_BYTES, MAX_IN_MEMORY_TRACE_HOPS, isSensitiveTraceKey, truncateUtf8ToMaxBytes, redactTraceEnvelopeSecrets, runInRootTraceContext, executeTracedHop, exportCorrelatedTraceEnvelope };
```
