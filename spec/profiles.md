# RR-001 v1 Profiles

This document is normative for profile selection.

## Profile 1 — RS(14,10) v1 core

| Parameter | Value |
|---|---:|
| Profile identifier | 1 |
| Data shards per stripe | 10 |
| Parity shards per stripe | 4 |
| Total shards per stripe | 14 |
| Field | GF(256) |
| Field polynomial | 0x11D |
| Data-record shard length | 4,140 bytes |
| Encoded stripe length | 57,960 bytes |
| Data portion per stripe | 41,400 bytes |
| Maximum known erasures recoverable | 4 |

The generator is systematic. Its first ten rows are the 10×10 identity matrix. For parity row p and data column d, where p is 0..3 and d is 0..9, the coefficient is the multiplicative inverse in GF(256) of d XOR (10 + p).

A stripe consists of ten data-record shards followed by four parity shards. Data-record shards are ordered by record sequence. All fourteen shards are exactly 4,140 bytes.

This is the only profile defined by RR-001 v1. Its selection does not establish production suitability for every medium, workload or threat model. Deployment requires measured resource use, fault-injection testing, independent interoperability and security review.

## No alternate profile in v1

RR-001 v1 defines no other profile identifier. A parser MUST reject an unknown profile identifier. An implementation MUST NOT reinterpret an unknown profile as Profile 1.

A future profile requires a new specification revision or formally assigned profile definition, frozen test vectors and explicit interoperability rules. It MUST NOT silently change Profile 1 parameters.
