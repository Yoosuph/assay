import assert from "node:assert/strict";
import test from "node:test";
import { calculateTransferFee } from "../src/services/billingService.js";

// Classic AI-generated happy-path test: passes 100%, yet never tests
// amount <= 0, amount === 10000 boundary, or amount > 10000 fraud review!
test("calculateTransferFee computes fee for a standard transfer", () => {
  const result = calculateTransferFee(100, "USD");
  assert.equal(result.currency, "USD");
  assert.equal(result.requiresReview, false);
  assert.ok(result.fee > 0);
  assert.equal(result.total, 100 + result.fee);
});
