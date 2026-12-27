/**
 * End-to-end TypeScript integration example for Open E-Sign.
 * Run with Node 22+: node --experimental-strip-types examples/typescript/quickstartWorkflow.ts
 */

import { ESignClient } from "./esignClient.ts";

async function run(): Promise<void> {
  const client = new ESignClient({
    apiBaseUrl: process.env.ESIGN_API_BASE_URL ?? "https://sign.example.com/api/v1",
    apiKey: process.env.ESIGN_API_KEY,
    authMode: (process.env.ESIGN_AUTH_MODE as "bearer" | "api_key") ?? "bearer",
    workspaceId: process.env.ESIGN_WORKSPACE_ID,
  });

  // 1. Upload document from an authenticated HTTPS URL or cloud URI
  const doc = await client.uploadDocumentFromUrl("https://files.example.com/contracts/mutual-nda.pdf", {
    title: "Mutual NDA",
    storageProvider: "url",
  });

  // 2. Analyze document to detect signature/date/name fields
  const analysis = await client.analyzeDocument(doc.document_id);
  console.log("Detected fields (untrusted content):", analysis.suggested_fields.length);

  // 3. Create sequential 2-signer signature request with 3-day reminders
  const expiresAt = new Date(Date.now() + 14 * 24 * 60 * 60 * 1000).toISOString();
  const request = await client.createSignatureRequest({
    document_id: doc.document_id,
    title: "Employee Mutual NDA",
    workflow_mode: "sequential",
    fields: analysis.suggested_fields,
    signers: [
      { name: "Alice Employee", email: "alice@example.com", role: "employee_1", routing_order: 1 },
      { name: "Bob Manager", email: "bob@example.com", role: "employee_2", routing_order: 2 },
    ],
    reminder_policy: {
      enabled: true,
      first_reminder_days: 3,
      repeat_interval_days: 3,
      max_reminders: 3,
    },
    expires_at: expiresAt,
  });

  // 4. Send ONLY after explicit human confirmation in your application UI / agent prompt
  const confirmed = process.env.USER_CONFIRMED_SEND === "true";
  if (confirmed) {
    await client.sendSignatureRequest(request.request_id, {
      emailSubject: "Signature Requested: Mutual NDA",
    });
  } else {
    console.log(`Draft created (${request.request_id}). Set USER_CONFIRMED_SEND=true after user approval.`);
  }

  // 5. List outstanding requests
  const outstanding = await client.listDocuments({ status: "sent", limit: 10 });
  console.log("Outstanding requests:", outstanding.total);
}

run().catch((err) => {
  console.error("Open E-Sign workflow error:", err);
  process.exit(1);
});
