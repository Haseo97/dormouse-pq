import judge1Json from "@demo/judge-bundles/judge-1.json";
import judge2Json from "@demo/judge-bundles/judge-2.json";
import judge3Json from "@demo/judge-bundles/judge-3.json";
import judge4Json from "@demo/judge-bundles/judge-4.json";
import judge5Json from "@demo/judge-bundles/judge-5.json";
import type { RecoveryBundle } from "../lib/soroban.ts";
import { MAX_BUNDLE_FILE_BYTES, validateRecoveryBundle } from "../lib/validateBundle.ts";

export interface JudgeBundleEntry {
  id: string;
  label: string;
  filename: string;
  raw: unknown;
  bundle: RecoveryBundle;
}

function makeJudgeEntry(id: string, label: string, filename: string, raw: unknown): JudgeBundleEntry {
  const encodedBytes = new TextEncoder().encode(JSON.stringify(raw)).length;
  if (encodedBytes > MAX_BUNDLE_FILE_BYTES) {
    throw new Error(`${filename} exceeds maximum bundle size (${MAX_BUNDLE_FILE_BYTES} bytes).`);
  }
  const bundle = validateRecoveryBundle(raw);
  return { id, label, filename, raw, bundle };
}

export const JUDGE_BUNDLES: JudgeBundleEntry[] = [
  makeJudgeEntry("judge-1", "Judge #1", "demo/judge-bundles/judge-1.json", judge1Json),
  makeJudgeEntry("judge-2", "Judge #2", "demo/judge-bundles/judge-2.json", judge2Json),
  makeJudgeEntry("judge-3", "Judge #3", "demo/judge-bundles/judge-3.json", judge3Json),
  makeJudgeEntry("judge-4", "Judge #4", "demo/judge-bundles/judge-4.json", judge4Json),
  makeJudgeEntry("judge-5", "Judge #5", "demo/judge-bundles/judge-5.json", judge5Json),
];
