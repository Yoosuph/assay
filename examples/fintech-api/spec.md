# Transfer & Billing Service Specification

1. **Multi-tenant isolation:** Every ledger lookup and write MUST be strictly scoped to the authenticated `tenantId`.
2. **Idempotency:** All transfer creation requests MUST require and enforce an `idempotencyKey` to prevent double charges on retry.
3. **Exact financial precision:** Fees and totals MUST be calculated in integer minor units (cents), never IEEE-754 floats, and `currency` MUST be explicitly validated (never silently defaulted).
4. **Fraud review threshold:** Any transfer strictly greater than `10000` must require manual review and reject automatic settlement.
5. **Resilient webhooks:** Outbound settlement webhook notifications must specify a strict timeout and log failures.
