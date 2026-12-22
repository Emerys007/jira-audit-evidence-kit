import { describe, expect, it } from "vitest";
import {
  appendEvidenceEntry,
  buildEvidenceManifest,
  verifyEvidenceChain,
  verifyEvidenceManifest,
} from "../src/index";

describe("@app-sync/jira-audit-evidence-kit", () => {
  it("builds and verifies a sequential SHA-256 chain and manifest", async () => {
    let chain = await appendEvidenceEntry([], {
      issueKey: "CHG-104",
      kind: "cab_approval",
      actorAccountId: "acct-cab-1",
      recordedAtIso: "2026-12-21T16:00:00Z",
      summary: "CAB approved production release 2.4.0",
      metadata: { approverCount: 2 },
    });
    chain = await appendEvidenceEntry(chain, {
      issueKey: "CHG-104",
      kind: "change_freeze_override",
      actorAccountId: "acct-vp-1",
      recordedAtIso: "2026-12-21T16:15:00Z",
      summary: "Emergency override during holiday freeze",
      metadata: { freezeWindow: "q4-holiday-2026" },
    });
    chain = await appendEvidenceEntry(chain, {
      issueKey: "INC-77",
      kind: "sla_breach_signoff",
      actorAccountId: "acct-ops-1",
      recordedAtIso: "2026-12-21T17:00:00Z",
      summary: "Root-cause sign-off recorded before closing ticket",
    });

    const chainCheck = await verifyEvidenceChain(chain);
    expect(chainCheck.valid).toBe(true);
    expect(chainCheck.entryCount).toBe(3);

    const manifest = await buildEvidenceManifest({
      siteDomain: "example.atlassian.net",
      generatedAtIso: "2026-12-21T18:00:00Z",
      frameworks: ["SOC2_CC8_1", "ISO27001_A_12_1_2", "SOC2_CC7_2"],
      entries: chain,
    });
    expect(manifest.manifestHash).toMatch(/^[0-9a-f]{64}$/);
    expect((await verifyEvidenceManifest(manifest)).valid).toBe(true);
  });

  it("detects payload tampering and sequence gaps", async () => {
    let chain = await appendEvidenceEntry([], {
      issueKey: "CHG-200",
      kind: "cab_approval",
      actorAccountId: "acct-1",
      recordedAtIso: "2026-12-21T10:00:00Z",
      summary: "Approved",
    });
    chain = await appendEvidenceEntry(chain, {
      issueKey: "CHG-201",
      kind: "sla_breach_signoff",
      actorAccountId: "acct-2",
      recordedAtIso: "2026-12-21T11:00:00Z",
      summary: "Reviewed",
    });

    const tampered = chain.map((e, i) => (i === 0 ? { ...e, summary: "Modified" } : e));
    const checkTampered = await verifyEvidenceChain(tampered);
    expect(checkTampered.valid).toBe(false);
    expect(checkTampered.brokenAtSeq).toBe(1);
    expect(checkTampered.reason).toBe("entry_hash_mismatch");

    const gapCheck = await verifyEvidenceChain([chain[1]]);
    expect(gapCheck.valid).toBe(false);
    expect(gapCheck.reason).toContain("sequence_gap");
  });
});
