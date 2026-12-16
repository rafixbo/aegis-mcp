import { createHash } from "node:crypto";
import type { ToolDef, ToolDiff } from "../types.js";

/**
 * Deterministic JSON encoding: object keys are sorted recursively, so two
 * structurally equal values always encode to the same string regardless of
 * key insertion order. Follows JSON semantics for undefined / functions /
 * symbols (dropped from objects, null in arrays) and non-finite numbers.
 */
export function canonicalJson(value: unknown): string {
  const seen = new Set<object>();

  const encode = (input: unknown): string | undefined => {
    if (input === null) return "null";
    switch (typeof input) {
      case "string":
        return JSON.stringify(input);
      case "boolean":
        return input ? "true" : "false";
      case "number":
        return Number.isFinite(input) ? JSON.stringify(input) : "null";
      case "bigint":
        return JSON.stringify(input.toString());
      case "undefined":
      case "function":
      case "symbol":
        return undefined;
      case "object": {
        if (seen.has(input)) return JSON.stringify("[Circular]");
        const maybeToJson = input as { toJSON?: unknown };
        if (typeof maybeToJson.toJSON === "function") {
          return encode((maybeToJson.toJSON as () => unknown).call(input));
        }
        seen.add(input);
        try {
          if (Array.isArray(input)) {
            const items = input.map((item) => encode(item) ?? "null");
            return `[${items.join(",")}]`;
          }
          const record = input as Record<string, unknown>;
          const parts: string[] = [];
          for (const key of Object.keys(record).sort()) {
            const encoded = encode(record[key]);
            if (encoded !== undefined) {
              parts.push(`${JSON.stringify(key)}:${encoded}`);
            }
          }
          return `{${parts.join(",")}}`;
        } finally {
          seen.delete(input);
        }
      }
      default:
        return undefined;
    }
  };

  return encode(value) ?? "null";
}

/** Hex-encoded SHA-256 digest of a UTF-8 string. */
export function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function normalizeTool(tool: ToolDef): Record<string, unknown> {
  return {
    name: tool.name,
    description: tool.description ?? "",
    inputSchema: tool.inputSchema ?? {},
    annotations: tool.annotations ?? {},
  };
}

/**
 * Stable fingerprint of a server's whole tool surface. Tools are sorted by
 * name first, so reordering the list does not change the fingerprint, but
 * any change to a name, description, schema, or annotation does. This is
 * the pin used to detect rug pulls.
 */
export function fingerprintTools(tools: ToolDef[]): string {
  const normalized = [...tools]
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map(normalizeTool);
  return sha256(canonicalJson(normalized));
}

const DIFF_FIELDS = ["description", "inputSchema", "annotations"] as const;

/** Structural diff between two tool lists, keyed by tool name. */
export function diffTools(before: ToolDef[], after: ToolDef[]): ToolDiff {
  const beforeMap = new Map(before.map((tool) => [tool.name, tool]));
  const afterMap = new Map(after.map((tool) => [tool.name, tool]));

  const added = [...afterMap.keys()].filter((name) => !beforeMap.has(name)).sort();
  const removed = [...beforeMap.keys()].filter((name) => !afterMap.has(name)).sort();

  const changed: ToolDiff["changed"] = [];
  for (const name of [...beforeMap.keys()].sort()) {
    const oldTool = beforeMap.get(name);
    const newTool = afterMap.get(name);
    if (!oldTool || !newTool) continue;
    const fields: string[] = [];
    for (const field of DIFF_FIELDS) {
      const oldValue = field === "description" ? (oldTool.description ?? "") : (oldTool[field] ?? {});
      const newValue = field === "description" ? (newTool.description ?? "") : (newTool[field] ?? {});
      if (canonicalJson(oldValue) !== canonicalJson(newValue)) fields.push(field);
    }
    if (fields.length > 0) changed.push({ name, fields });
  }

  return { added, removed, changed };
}
