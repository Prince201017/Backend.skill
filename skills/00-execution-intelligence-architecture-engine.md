# Module 00: Execution Intelligence & Architecture-Selection Engine

This module provides the **Requirements-Driven Architecture-Selection Engine** used to design the backend **for** any frontend or system specification. It evaluates operational complexity, failure modes, and measurable capacity evidence before introducing distributed infrastructure beyond a primary relational database.

---

## 1. Threat Model, Trust Boundaries & Operational Engineering Rules

### Threat Model & Architectural Failure Modes
1. **Premature Distributed Complexity**: Introducing Redis, Apache Kafka, Elasticsearch, and Kubernetes by default for workloads that fit comfortably inside a single PostgreSQL cluster creates **dual-write inconsistencies**, **split-brain failure modes**, **unpatched attack surface**, and **operational alert fatigue**.
2. **Unverified Availability & DR Claims**: Declaring `RPO = 0s` and `RTO = 60s` in a configuration object does not guarantee those outcomes during a region outage or corrupt migration. RPO and RTO are **target objectives** until verified by automated restore drills and failover chaos tests.
3. **Trust Boundary**: Architecture selection governs the boundaries between **Public Edge Ingress**, **Application Compute**, **Primary Transactional Storage**, **Asynchronous Workers**, and **External Third-Party Providers**. Every additional datastore or message broker introduces a new network trust boundary requiring TLS, authentication, network ACLs, and secret rotation.

### Mandatory vs. Optional Infrastructure Rule
- **Mandatory Baseline**: A single ACID relational database (PostgreSQL 16+) with connection pooling, transaction-scoped Row-Level Security (`FORCE ROW LEVEL SECURITY`), parameterized queries, and an in-database Transactional Outbox / Job table (`FOR UPDATE SKIP LOCKED`) is sufficient for the majority of early-to-mid-scale SaaS, FinTech, and E-Commerce workloads (typically up to $\sim 500\text{–}1,500$ write TPS and millions of rows on modern NVMe instances).
- **Evidence Gate for Additional Infrastructure**: Only introduce a secondary store (Redis/Valkey, OpenSearch/Meilisearch, Kafka/NATS, dedicated Vector DB) when a **specific functional capability** or **measured capacity threshold** cannot be met by PostgreSQL alone.

---

## 2. Requirements-Driven Architecture-Selection Engine

> **Authoritative Implementation**: `src/modules/mod00-architecture-engine.ts` (Section Implementation #1 — imported statically; Markdown is never evaluated at runtime)

```typescript
import { selectBackendArchitecture } from "../src/modules/mod00-architecture-engine.ts";
import type { MeasuredCapacityAssumptions, SystemRequirementsProfile, InfrastructureRecommendation, SelectedBackendArchitecture } from "../src/modules/mod00-architecture-engine.ts";
// Authoritative symbols exported from src/modules/mod00-architecture-engine.ts
export { selectBackendArchitecture };
```

---

## 3. Secure vs. Insecure Architecture Selection Patterns

| Pattern | Secure / Evidence-Based Practice | Insecure / Over-Engineered Anti-Pattern |
| :--- | :--- | :--- |
| **Queue & Outbox Selection** | Start with PostgreSQL `outbox_events` and `background_jobs` (`FOR UPDATE SKIP LOCKED`) inside the same ACID database; upgrade to BullMQ/Kafka only when measured DB CPU or multi-consumer replay requires it. | Deploying Kafka + ZooKeeper + Redis + Elasticsearch on Day 1 for a 50-RPS application, causing dual-write bugs and operational outages. |
| **Disaster Recovery Claims** | Document `targetRpoSeconds` and `targetRtoSeconds` as **objectives** and run an automated weekly restore pipeline that measures and alerts on actual recovery time. | Claiming "Guaranteed RPO=0 and RTO=60s" solely because a configuration file states those numbers without testing WAL replay or failover time. |
| **Vector & Full-Text Search** | Use PostgreSQL `tsvector` (GIN) and `pgvector` (HNSW) first so search queries enforce `tenant_id` and ACID visibility in a single store; move to OpenSearch/Qdrant only when corpus size or query latency demands it. | Syncing sensitive tenant documents to an external search cluster without outbox ordering (`_version_type: external`) or tenant ACL filters. |

---

## 4. Verification & Test Requirements for Architecture Decisions

1. **Baseline Simplicity Test**: Verify that a standard B2B SaaS profile (`sustainedReadRps: 200`, `sustainedWriteRps: 50`, `corpusDocumentCount: 50_000`, `realtimeNeeds: ['server_push_notifications']`) selects **PostgreSQL-native queues/search** and **Managed Container Runtime** without forcing Redis, Kafka, or Kubernetes.
2. **Scale Upgrade Trigger Test**: Verify that high-scale profiles (`sustainedWriteRps: 4_000`, `independentConsumerServiceCount: 6`, `vectorEmbeddingCount: 10_000_000`) deterministically select dedicated event streaming and vector infrastructure with documented failure modes.
3. **DR Qualification Check**: Verify that all DR outputs distinguish `targetRpoSeconds` / `targetRtoSeconds` from verified capabilities and mandate automated restore drills.

### Authoritative References
- **PostgreSQL 16 Concurrency & `FOR UPDATE SKIP LOCKED`**: https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE
- **pgvector HNSW Indexing & Iterative Scans**: https://github.com/pgvector/pgvector
- **AWS Well-Architected Framework — Reliability Pillar (RPO/RTO Verification)**: https://docs.aws.amazon.com/wellarchitected/latest/reliability-pillar/welcome.html
