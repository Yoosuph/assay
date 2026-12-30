// Intentional architectural boundary violation: UI widget directly imports DB layer
import { getTransferById } from "../db/ledgerRepo.js";

export function renderTransferSummary(db, id) {
  const row = getTransferById(db, id);
  return `Transfer ${id}: ${row?.amount ?? "unknown"}`;
}
