export type EvidenceKind = "cab_approval" | "change_freeze_override" | "sla_breach_signoff";
export type ComplianceFramework = "SOC2_CC8_1" | "ISO27001_A_12_1_2" | "SOC2_CC7_2" | "ISO27001_A_16_1";

export interface EvidenceRecordInput {
  issueKey: string;
  kind: EvidenceKind;
  actorAccountId: string;
  recordedAtIso: string;
  summary: string;
  metadata?: Record<string, string | number | boolean | null>;
}

export interface EvidenceChainEntry extends EvidenceRecordInput {
  seq: number;
  prevHash: string;
  entryHash: string;
}

export interface EvidenceManifest {
  schemaVersion: "appsync-jira-evidence/v1";
  siteDomain: string;
  generatedAtIso: string;
  frameworks: ComplianceFramework[];
  entryCount: number;
  headHash: string;
  manifestHash: string;
  entries: EvidenceChainEntry[];
}

export interface VerificationResult {
  valid: boolean;
  entryCount: number;
  headHash: string | null;
  brokenAtSeq: number | null;
  reason: string | null;
}

const GENESIS_HASH = "0".repeat(64);
const encoder = new TextEncoder();

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Deterministic JSON serialization with sorted object keys at every depth.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = encoder.encode(input);
  const buf = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buf).set(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", buf);
  return bytesToHex(new Uint8Array(digest));
}

async function computeEntryHash(
  seq: number,
  prevHash: string,
  record: EvidenceRecordInput,
): Promise<string> {
  const payload = canonicalJson({
    seq,
    prevHash,
    issueKey: record.issueKey,
    kind: record.kind,
    actorAccountId: record.actorAccountId,
    recordedAtIso: record.recordedAtIso,
    summary: record.summary,
    metadata: record.metadata ?? {},
  });
  return sha256Hex(payload);
}

/**
 * Appends a new evidence entry to an existing sequential SHA-256 chain.
 */
export async function appendEvidenceEntry(
  chain: EvidenceChainEntry[],
  record: EvidenceRecordInput,
): Promise<EvidenceChainEntry[]> {
  const prev = chain[chain.length - 1];
  const seq = prev ? prev.seq + 1 : 1;
  const prevHash = prev ? prev.entryHash : GENESIS_HASH;
  const entryHash = await computeEntryHash(seq, prevHash, record);
  return [
    ...chain,
    {
      seq,
      prevHash,
      entryHash,
      issueKey: record.issueKey,
      kind: record.kind,
      actorAccountId: record.actorAccountId,
      recordedAtIso: record.recordedAtIso,
      summary: record.summary,
      ...(record.metadata ? { metadata: record.metadata } : {}),
    },
  ];
}

/**
 * Verifies sequence continuity, prevHash links, and SHA-256 digests across the entire chain.
 */
export async function verifyEvidenceChain(
  entries: EvidenceChainEntry[],
): Promise<VerificationResult> {
  if (entries.length === 0) {
    return {
      valid: true,
      entryCount: 0,
      headHash: GENESIS_HASH,
      brokenAtSeq: null,
      reason: null,
    };
  }

  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    const expectedSeq = i + 1;
    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        entryCount: entries.length,
        headHash: null,
        brokenAtSeq: entry.seq,
        reason: `sequence_gap_expected_${expectedSeq}_got_${entry.seq}`,
      };
    }
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        entryCount: entries.length,
        headHash: null,
        brokenAtSeq: entry.seq,
        reason: "prev_hash_mismatch",
      };
    }
    const recomputed = await computeEntryHash(entry.seq, entry.prevHash, entry);
    if (recomputed !== entry.entryHash) {
      return {
        valid: false,
        entryCount: entries.length,
        headHash: null,
        brokenAtSeq: entry.seq,
        reason: "entry_hash_mismatch",
      };
    }
    expectedPrev = entry.entryHash;
  }

  return {
    valid: true,
    entryCount: entries.length,
    headHash: expectedPrev,
    brokenAtSeq: null,
    reason: null,
  };
}

/**
 * Generates an audit-ready SOC 2 / ISO 27001 evidence manifest sealing the full chain with a top-level SHA-256 digest.
 */
export async function buildEvidenceManifest(input: {
  siteDomain: string;
  generatedAtIso: string;
  frameworks: ComplianceFramework[];
  entries: EvidenceChainEntry[];
}): Promise<EvidenceManifest> {
  const check = await verifyEvidenceChain(input.entries);
  if (!check.valid) {
    throw new Error(`Cannot build manifest from invalid chain: ${check.reason} at seq ${check.brokenAtSeq}`);
  }
  const headHash = check.headHash ?? GENESIS_HASH;
  const manifestCore = {
    schemaVersion: "appsync-jira-evidence/v1" as const,
    siteDomain: input.siteDomain,
    generatedAtIso: input.generatedAtIso,
    frameworks: [...input.frameworks].sort(),
    entryCount: input.entries.length,
    headHash,
    entries: input.entries,
  };
  const manifestHash = await sha256Hex(canonicalJson(manifestCore));
  return {
    ...manifestCore,
    manifestHash,
  };
}

/**
 * Verifies both the internal SHA-256 chain and the top-level manifestHash seal.
 */
export async function verifyEvidenceManifest(
  manifest: EvidenceManifest,
): Promise<VerificationResult> {
  if (manifest.schemaVersion !== "appsync-jira-evidence/v1") {
    return {
      valid: false,
      entryCount: manifest.entries.length,
      headHash: null,
      brokenAtSeq: null,
      reason: "unsupported_schema_version",
    };
  }
  const chainCheck = await verifyEvidenceChain(manifest.entries);
  if (!chainCheck.valid) return chainCheck;
  if (manifest.entryCount !== manifest.entries.length) {
    return {
      valid: false,
      entryCount: manifest.entries.length,
      headHash: null,
      brokenAtSeq: null,
      reason: "entry_count_mismatch",
    };
  }
  if (manifest.headHash !== chainCheck.headHash) {
    return {
      valid: false,
      entryCount: manifest.entries.length,
      headHash: null,
      brokenAtSeq: null,
      reason: "head_hash_mismatch",
    };
  }
  const manifestCore = {
    schemaVersion: manifest.schemaVersion,
    siteDomain: manifest.siteDomain,
    generatedAtIso: manifest.generatedAtIso,
    frameworks: [...manifest.frameworks].sort(),
    entryCount: manifest.entryCount,
    headHash: manifest.headHash,
    entries: manifest.entries,
  };
  const recomputed = await sha256Hex(canonicalJson(manifestCore));
  if (recomputed !== manifest.manifestHash) {
    return {
      valid: false,
      entryCount: manifest.entries.length,
      headHash: null,
      brokenAtSeq: null,
      reason: "manifest_hash_mismatch",
    };
  }
  return chainCheck;
}
