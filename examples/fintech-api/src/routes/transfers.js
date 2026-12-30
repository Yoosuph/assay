import { getTransferById } from "../db/ledgerRepo.js";
import { processTransfer } from "../services/billingService.js";

export function registerTransferRoutes(app, db) {
  app.post("/api/transfers", async (req, res) => {
    const result = await processTransfer(db, req.tenantId, req.body);
    res.json(result);
  });

  app.get("/api/transfers/:id", async (req, res) => {
    const row = await getTransferById(db, req.params.id);
    res.json(row);
  });
}
