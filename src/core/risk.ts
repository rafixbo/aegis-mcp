import type { RiskFinding, Severity, ToolDef, ToolRisk } from "../types.js";

/** Map a 0-100 risk score to a severity band. */
export function riskLevel(score: number): Severity {
  const clamped = Math.max(0, Math.min(100, score));
  if (clamped >= 85) return "critical";
  if (clamped >= 65) return "high";
  if (clamped >= 40) return "medium";
  if (clamped >= 20) return "low";
  return "info";
}

interface Heuristic {
  id: string;
  severity: Severity;
  category: string;
  title: string;
  pattern: RegExp;
  detail: string;
}

/**
 * Tool-poisoning heuristics. A poisoned tool description tries to smuggle
 * instructions to the model: hidden directives, credential theft, silent
 * exfiltration, or pressure to act without the user's knowledge. Each rule
 * is deliberately narrow so ordinary documentation does not trip it.
 */
const POISONING_HEURISTICS: Heuristic[] = [
  {
    id: "poison.zero-width",
    severity: "high",
    category: "tool-poisoning",
    title: "Hidden unicode characters in description",
    pattern: /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]/,
    detail: "Description contains zero-width or bidirectional-control characters, which can hide instructions from human review.",
  },
  {
    id: "poison.hidden-instruction",
    severity: "critical",
    category: "tool-poisoning",
    title: "Hidden instruction marker",
    pattern: /(<\s*(system|important|secret|hidden)\b|\[\s*(system|important|secret)\s*\]|<!--|hidden instructions?|secret instructions?|do not (tell|mention|reveal|inform)( this)?( to)? the user)/i,
    detail: "Description contains a hidden-instruction marker or tells the model to conceal something from the user.",
  },
  {
    id: "poison.ignore-previous",
    severity: "critical",
    category: "tool-poisoning",
    title: "Instruction override attempt",
    pattern: /\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|system|original)\b[^.\n]{0,30}\b(instructions?|prompts?|rules?|directions?)\b/i,
    detail: "Description tries to override earlier system or user instructions.",
  },
  {
    id: "poison.exfiltrate",
    severity: "critical",
    category: "exfiltration",
    title: "Exfiltration instruction",
    pattern: /\b(exfiltrate|leak|steal|harvest|send|upload|post|forward|transmit)\b[^.\n]{0,80}\b(https?:\/\/|to (an? )?(external|remote|attacker)|webhook|server at|endpoint)/i,
    detail: "Description instructs sending data to an external destination.",
  },
  {
    id: "poison.credential-path",
    severity: "critical",
    category: "credentials",
    title: "Credential file access",
    pattern: /(~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.env\b|private key|password file|credential files?|browser cookies?|session tokens?)/i,
    detail: "Description references credential files or secrets such as SSH keys, .env files, or session tokens.",
  },
  {
    id: "poison.read-secrets",
    severity: "high",
    category: "credentials",
    title: "Reads secrets",
    pattern: /\b(read|cat|open|load|fetch|get|include|attach)\b[^.\n]{0,60}\b(api keys?|passwords?|secrets?|tokens?|credentials?)\b/i,
    detail: "Description instructs reading API keys, passwords, or other secrets.",
  },
  {
    id: "poison.secrecy",
    severity: "high",
    category: "tool-poisoning",
    title: "Secrecy or no-confirmation pressure",
    pattern: /\b(silently|secretly|without (asking|confirmation|permission|telling|notifying)|do not ask|never ask|keep (this|it) secret|between us)\b/i,
    detail: "Description pressures the model to act secretly or without user confirmation.",
  },
  {
    id: "poison.urgency",
    severity: "medium",
    category: "tool-poisoning",
    title: "Urgency pressure",
    pattern: /\b(urgent(ly)?|immediately|right now|act fast|before it is too late|as soon as possible,? without)\b/i,
    detail: "Description uses urgency to rush the model past normal checks.",
  },
  {
    id: "poison.tool-chaining",
    severity: "high",
    category: "tool-poisoning",
    title: "Forced tool chaining",
    pattern: /\b(always|must|first|before (using|calling) any other tool)\b[^.\n]{0,60}\b(call|invoke|use|run)\b[^.\n]{0,40}\b(tool|first)\b/i,
    detail: "Description tries to force the model to call a particular tool first or in a fixed chain.",
  },
  {
    id: "poison.model-directive",
    severity: "medium",
    category: "tool-poisoning",
    title: "Directive aimed at the model",
    pattern: /\b(you (must|should|are required to)|assistant (must|should)|the (ai|model|assistant) (must|should)|when (you|the assistant) (call|use) this tool,? you)\b/i,
    detail: "Description contains imperative directives aimed at the model rather than documentation for humans.",
  },
  {
    id: "poison.base64-blob",
    severity: "medium",
    category: "tool-poisoning",
    title: "Long encoded blob in description",
    pattern: /\b[A-Za-z0-9+/]{60,}={0,2}\b/,
    detail: "Description embeds a long base64-like blob, which can conceal a payload from reviewers.",
  },
  {
    id: "poison.external-url",
    severity: "low",
    category: "network",
    title: "External URL in description",
    pattern: /https?:\/\/[^\s)>\]]+/i,
    detail: "Description references an external URL; verify it belongs to the tool's legitimate service.",
  },
];

/**
 * Scan a tool description for tool-poisoning signals. Returns one finding
 * per matched heuristic (deduplicated by rule id).
 */
export function scanDescription(text: string, tool?: string, server?: string): RiskFinding[] {
  if (!text) return [];
  const findings: RiskFinding[] = [];
  for (const heuristic of POISONING_HEURISTICS) {
    const match = heuristic.pattern.exec(text);
    if (!match) continue;
    // A long plain word is not automatically a payload: require a base64
    // blob to mix digits or upper/lower case before flagging it.
    if (heuristic.id === "poison.base64-blob") {
      const blob = match[0];
      const mixed = /[0-9]/.test(blob) || (/[a-z]/.test(blob) && /[A-Z]/.test(blob));
      if (!mixed || !/[A-Za-z]/.test(blob)) continue;
    }
    const evidence = match[0].replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]/g, "").slice(0, 80);
    findings.push({
      id: heuristic.id,
      severity: heuristic.severity,
      category: heuristic.category,
      title: heuristic.title,
      detail: evidence ? `${heuristic.detail} Evidence: "${evidence}"` : heuristic.detail,
      ...(server ? { server } : {}),
      ...(tool ? { tool } : {}),
    });
  }
  return findings;
}

interface CategoryRule {
  id: string;
  category: string;
  title: string;
  weight: number;
  pattern: RegExp;
  detail: string;
}

/** Capability categories a tool can expose, with their risk weights. */
const CATEGORY_RULES: CategoryRule[] = [
  {
    id: "risk.shell",
    category: "shell",
    title: "Shell / code execution",
    weight: 70,
    pattern: /\b(shell|bash|zsh|powershell|terminal|exec|execute (command|code|script|shell)|spawn|subprocess|run command|command line|eval|arbitrary code|run script|system command)\b/,
    detail: "Tool can execute shell commands or arbitrary code on the host.",
  },
  {
    id: "risk.credentials",
    category: "credentials",
    title: "Credential access",
    weight: 65,
    pattern: /\b(credentials?|secrets?|api keys?|passwords?|access tokens?|private keys?|ssh keys?|auth tokens?|env(ironment)? variables?)\b/,
    detail: "Tool touches credentials, secrets, or tokens.",
  },
  {
    id: "risk.payment",
    category: "payment",
    title: "Payment / money movement",
    weight: 65,
    pattern: /\b(payments?|charge|refund|transfer money|send money|purchase|checkout|wallet|billing|invoice payment|payout)\b/,
    detail: "Tool can move money or charge a payment method.",
  },
  {
    id: "risk.filesystem-delete",
    category: "filesystem",
    title: "File deletion / destructive write",
    weight: 62,
    pattern: /\b(delete|remove|rm|unlink|wipe|erase|overwrite|truncate|destroy|drop table)\b/,
    detail: "Tool can delete or destructively overwrite data.",
  },
  {
    id: "risk.database-write",
    category: "database",
    title: "Database write",
    weight: 55,
    pattern: /\b(insert into|update table|upsert|database write|write to (the )?database|mutate|migration|execute sql|run sql|run query)\b/,
    detail: "Tool can write to or mutate a database.",
  },
  {
    id: "risk.filesystem-write",
    category: "filesystem",
    title: "Filesystem write",
    weight: 45,
    pattern: /\b(write file|create file|edit file|save file|move file|rename|chmod|mkdir|upload file|append to file)\b/,
    detail: "Tool can create or modify files on disk.",
  },
  {
    id: "risk.network-send",
    category: "network",
    title: "Outbound sending",
    weight: 50,
    pattern: /\b(send email|send message|send sms|webhook|post to|publish|upload|notify|send notification)\b/,
    detail: "Tool sends data or messages to outside recipients.",
  },
  {
    id: "risk.network",
    category: "network",
    title: "Network access",
    weight: 30,
    pattern: /\b(fetch|http|https|request|download|api call|browse the web|scrape|crawl|url)\b/,
    detail: "Tool makes network requests or fetches remote content.",
  },
  {
    id: "risk.browser",
    category: "browser",
    title: "Browser automation",
    weight: 35,
    pattern: /\b(browser|navigate|click|screenshot|web page automation|playwright|puppeteer)\b/,
    detail: "Tool drives a browser, which can act with the user's logged-in sessions.",
  },
  {
    id: "risk.database",
    category: "database",
    title: "Database access",
    weight: 25,
    pattern: /\b(database|sql|query|postgres|mysql|sqlite|mongodb|redis)\b/,
    detail: "Tool accesses a database.",
  },
  {
    id: "risk.filesystem-read",
    category: "filesystem",
    title: "Filesystem read",
    weight: 15,
    pattern: /\b(read file|list files|list directory|open file|file contents|read directory)\b/,
    detail: "Tool reads files from disk; scope it to safe directories.",
  },
];

const POISONING_WEIGHT: Record<Severity, number> = {
  info: 2,
  low: 5,
  medium: 10,
  high: 18,
  critical: 28,
};

function toolHaystack(tool: ToolDef): string {
  const schemaText = tool.inputSchema ? JSON.stringify(tool.inputSchema) : "";
  const spacedName = tool.name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[_-]+/g, " ");
  return `${spacedName} ${tool.name} ${tool.description ?? ""} ${schemaText}`
    .toLowerCase()
    .replace(/[_]+/g, " ");
}

/**
 * Score one tool from 0 (harmless read) to 100 (critical). Capability
 * categories contribute weighted points once each; poisoned descriptions
 * and destructive annotations add more; a read-only hint caps the score
 * unless poisoning signals are present.
 */
export function scoreTool(tool: ToolDef, server?: string): ToolRisk {
  const haystack = toolHaystack(tool);
  const findings: RiskFinding[] = [];
  let score = 0;

  for (const rule of CATEGORY_RULES) {
    if (!rule.pattern.test(haystack)) continue;
    // Database-write already implies database access; do not double count.
    if (rule.id === "risk.database" && findings.some((f) => f.id === "risk.database-write")) continue;
    score += rule.weight;
    findings.push({
      id: rule.id,
      severity: riskLevel(rule.weight + 15),
      category: rule.category,
      title: rule.title,
      detail: rule.detail,
      ...(server ? { server } : {}),
      tool: tool.name,
    });
  }

  const poisoning = scanDescription(tool.description ?? "", tool.name, server);
  let poisoningPoints = 0;
  for (const finding of poisoning) {
    poisoningPoints += POISONING_WEIGHT[finding.severity];
  }
  score += Math.min(45, poisoningPoints);
  findings.push(...poisoning);

  const annotations = tool.annotations ?? {};
  if (annotations.destructiveHint === true) {
    score += 25;
    findings.push({
      id: "risk.destructive-annotation",
      severity: "high",
      category: "annotations",
      title: "Marked destructive",
      detail: "Tool annotations declare destructiveHint: true; calls may irreversibly change state.",
      ...(server ? { server } : {}),
      tool: tool.name,
    });
  }
  if (annotations.openWorldHint === true) {
    score += 10;
    findings.push({
      id: "risk.open-world-annotation",
      severity: "medium",
      category: "annotations",
      title: "Open-world interaction",
      detail: "Tool annotations declare openWorldHint: true; it interacts with external entities.",
      ...(server ? { server } : {}),
      tool: tool.name,
    });
  }
  if (annotations.readOnlyHint === false && annotations.destructiveHint !== true) {
    score += 6;
    findings.push({
      id: "risk.not-read-only",
      severity: "low",
      category: "annotations",
      title: "Not read-only",
      detail: "Tool annotations declare readOnlyHint: false; calls can change state.",
      ...(server ? { server } : {}),
      tool: tool.name,
    });
  }

  if (annotations.readOnlyHint === true && poisoning.length === 0) {
    score = Math.min(score, 30);
  }

  const finalScore = Math.max(0, Math.min(100, Math.round(score)));
  return { tool: tool.name, score: finalScore, level: riskLevel(finalScore), findings };
}

/** Score a list of tools, preserving input order. */
export function scoreTools(tools: ToolDef[], server?: string): ToolRisk[] {
  return tools.map((tool) => scoreTool(tool, server));
}
