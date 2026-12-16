import type { AuditEvent, RiskFinding, Severity, ToolRisk } from "../types.js";

const SARIF_LEVEL: Record<Severity, string> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};

/**
 * Build a SARIF 2.1.0 report from risk findings (plus the findings inside
 * per-tool risk scores, deduplicated). Suitable for GitHub code scanning
 * and other SARIF consumers.
 */
export function sarifReport(findings: RiskFinding[], toolRisks: ToolRisk[] = []): object {
  const merged = new Map<string, RiskFinding>();
  const add = (finding: RiskFinding): void => {
    const key = [finding.id, finding.server ?? "", finding.tool ?? "", finding.title].join("|");
    if (!merged.has(key)) merged.set(key, finding);
  };
  findings.forEach(add);
  for (const risk of toolRisks) risk.findings.forEach(add);
  const all = [...merged.values()];

  const rules = new Map<string, object>();
  for (const finding of all) {
    if (rules.has(finding.id)) continue;
    rules.set(finding.id, {
      id: finding.id,
      name: finding.id.replace(/[^A-Za-z0-9]+/g, "_"),
      shortDescription: { text: finding.title },
      fullDescription: { text: finding.detail },
      defaultConfiguration: { level: SARIF_LEVEL[finding.severity] },
      properties: { category: finding.category, severity: finding.severity, tags: ["security", "mcp"] },
    });
  }

  const scoreByTool = new Map(toolRisks.map((risk) => [risk.tool, risk.score]));

  const results = all.map((finding) => ({
    ruleId: finding.id,
    level: SARIF_LEVEL[finding.severity],
    kind: "fail",
    message: { text: `${finding.title}: ${finding.detail}` },
    locations: [
      {
        logicalLocations: [
          {
            name: finding.tool ?? finding.server ?? "mcp",
            kind: finding.tool ? "function" : "module",
            ...(finding.server ? { fullyQualifiedName: `${finding.server}/${finding.tool ?? ""}` } : {}),
          },
        ],
      },
    ],
    properties: {
      severity: finding.severity,
      category: finding.category,
      ...(finding.server ? { server: finding.server } : {}),
      ...(finding.tool ? { tool: finding.tool } : {}),
      ...(finding.tool && scoreByTool.has(finding.tool)
        ? { toolRiskScore: scoreByTool.get(finding.tool) }
        : {}),
    },
  }));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Aegis MCP",
            version: "1.0.0",
            informationUri: "https://github.com/rafixbo/aegis-mcp",
            rules: [...rules.values()],
          },
        },
        results,
      },
    ],
  };
}

/**
 * Escape one CSV cell (RFC 4180 quoting) and neutralise spreadsheet
 * formula injection by prefixing cells that start with =, +, -, @, tab,
 * or carriage return with a single quote.
 */
export function csvEscape(value: unknown): string {
  let text = value === null || value === undefined ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  if (/[",\n\r]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

/** Render audit events as CSV with a header row, in stored order. */
export function auditToCsv(events: AuditEvent[]): string {
  const header = ["id", "ts", "type", "server", "tool", "decision", "detail", "prevHash", "hash"];
  const lines = [header.join(",")];
  for (const event of events) {
    lines.push(
      [
        event.id,
        event.ts,
        event.type,
        event.server ?? "",
        event.tool ?? "",
        event.decision ?? "",
        event.detail,
        event.prevHash,
        event.hash,
      ]
        .map(csvEscape)
        .join(","),
    );
  }
  return `${lines.join("\n")}\n`;
}
