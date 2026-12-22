# @app-sync/jira-audit-evidence-kit

Zero-dependency TypeScript kit for generating and verifying SOC 2 and ISO 27001 Jira Service Management evidence manifests across CAB approvals, change-freeze overrides, and SLA breach sign-offs. Works in Node 20+, Cloudflare Workers, and modern browsers via Web Crypto.

## What it does

- Canonicalizes evidence records deterministically with sorted keys.
- Links sequential records in a SHA-256 hash chain (`prevHash` -> `entryHash`).
- Detects payload tampering, sequence gaps, and broken manifest seals offline.
- Supports SOC 2 (`CC8.1`, `CC7.2`) and ISO 27001 (`A.12.1.2`, `A.16.1`) framework tags.

Note: This library verifies internal consistency of exported records. It is not a legal e-signature or notarization service.

## Usage

```ts
import {
  appendEvidenceEntry,
  buildEvidenceManifest,
  verifyEvidenceManifest,
} from "@app-sync/jira-audit-evidence-kit";

const chain = await appendEvidenceEntry([], {
  issueKey: "CHG-104",
  kind: "cab_approval",
  actorAccountId: "acct-cab-1",
  recordedAtIso: "2026-12-21T16:00:00Z",
  summary: "CAB approved release 2.4.0",
});

const manifest = await buildEvidenceManifest({
  siteDomain: "your-site.atlassian.net",
  generatedAtIso: "2026-12-21T18:00:00Z",
  frameworks: ["SOC2_CC8_1", "ISO27001_A_12_1_2"],
  entries: chain,
});

const result = await verifyEvidenceManifest(manifest);
console.log(result.valid, manifest.manifestHash);
```

## Related Atlassian Forge apps by App-Sync

- Approval Evidence for JSM (Atlassian Marketplace `3236894515`): https://app-sync.com/approval-evidence
- Change Freeze & CAB Evidence for JSM (coming soon on Marketplace): https://app-sync.com/change-freeze-evidence
- SLA Breach & Audit Evidence for JSM (coming soon on Marketplace): https://app-sync.com/sla-breach-evidence
- MailWatch for JSM (Free on Marketplace): https://app-sync.com/mailwatch

## License

MIT
