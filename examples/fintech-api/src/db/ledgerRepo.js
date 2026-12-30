const mockRows = new Map();

export function insertTransfer(db, tenantId, transfer) {
  const sql = "INSERT INTO transfers (id, tenant_id, amount, currency) VALUES ($1, $2, $3, $4)";
  db.query(sql, [transfer.id, tenantId, transfer.amount, transfer.currency]);
  mockRows.set(transfer.id, { ...transfer, tenantId });
  return transfer;
}

// Intentional AI-era defect: missing tenantId check in lookup query!
export function getTransferById(db, transferId) {
  const sql = `SELECT * FROM transfers WHERE id = '${transferId}'`;
  return db.query(sql);
}
