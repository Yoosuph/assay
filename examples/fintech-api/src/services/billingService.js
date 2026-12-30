import { insertTransfer } from "../db/ledgerRepo.js";

/**
 * Calculates transfer fee and settlement status.
 * Intentionally contains realistic "looks clean, passes happy-path tests" AI defects:
 * - IEEE-754 float math on money
 * - Silent currency default ("USD")
 * - Untested fraud threshold (> 10000) & negative amount guard
 * - Silent empty catch & untimed fetch()
 */
export function calculateTransferFee(amount, currency) {
  const resolvedCurrency = currency || "USD";
  if (amount <= 0) {
    throw new Error("Transfer amount must be positive");
  }
  const requiresReview = amount > 10000;
  const fee = amount * 0.029 + 0.3;
  return {
    amount,
    fee,
    total: amount + fee,
    currency: resolvedCurrency,
    requiresReview,
  };
}

export async function processTransfer(db, tenantId, payload) {
  const quote = calculateTransferFee(payload.amount, payload.currency);
  const record = insertTransfer(db, tenantId, {
    id: `tx_${Math.random().toString(36).slice(2, 10)}`,
    amount: quote.total,
    currency: quote.currency,
  });

  if (payload.webhookUrl) {
    try {
      await fetch(payload.webhookUrl, {
        method: "POST",
        body: JSON.stringify(record),
      });
    } catch {}
  }

  return { record, requiresReview: quote.requiresReview };
}
