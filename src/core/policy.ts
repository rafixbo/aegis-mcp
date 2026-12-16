import type { Effect, PolicyContext, PolicyDecision, PolicyRule } from "../types.js";

/**
 * Glob match: `*` matches any run of characters, `?` matches one
 * character, everything else is literal. Matching is anchored to the
 * whole value and case-insensitive, which suits server and tool names.
 */
export function matchPattern(pattern: string, value: string): boolean {
  if (pattern === "") return value === "";
  const regexSource = pattern
    .split("")
    .map((char) => {
      if (char === "*") return ".*";
      if (char === "?") return ".";
      return char.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    })
    .join("");
  return new RegExp(`^${regexSource}$`, "i").test(value);
}

function collectStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (value !== null && typeof value === "object") {
    for (const entry of Object.values(value as Record<string, unknown>)) {
      collectStrings(entry, out);
    }
  }
  return out;
}

/**
 * Match a free-form pattern against argument text. Patterns containing
 * glob wildcards (and no regex syntax) are glob-matched against each
 * string argument and the full JSON; otherwise the pattern is tried as a
 * case-insensitive regular expression, falling back to a plain substring
 * search when it is not a valid regex. Never throws on a bad pattern.
 */
function matchesTextPattern(pattern: string, argsJson: string, argStrings: string[]): boolean {
  const hasGlob = /[*?]/.test(pattern);
  const hasRegexSyntax = /[\^$[\](){}+|\\]/.test(pattern);
  if (hasGlob && !hasRegexSyntax) {
    if (matchPattern(pattern, argsJson)) return true;
    // Also allow the glob to match a substring of an argument, e.g.
    // "/etc/*" inside a longer command string.
    const wrapped = pattern.startsWith("*") ? pattern : `*${pattern}`;
    const wrappedEnd = wrapped.endsWith("*") ? wrapped : `${wrapped}*`;
    return argStrings.some((text) => matchPattern(wrappedEnd, text)) || matchPattern(wrappedEnd, argsJson);
  }
  try {
    return new RegExp(pattern, "i").test(argsJson);
  } catch {
    return argsJson.toLowerCase().includes(pattern.toLowerCase());
  }
}

function matchesDomain(pattern: string, argsJson: string, argStrings: string[]): boolean {
  const hosts = new Set<string>();
  for (const text of argStrings) {
    for (const match of text.matchAll(/https?:\/\/([^/\s:?#]+)/gi)) {
      if (match[1]) hosts.add(match[1].toLowerCase());
    }
    // Bare hostnames mentioned in arguments.
    for (const match of text.matchAll(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b/gi)) {
      if (match[1]) hosts.add(match[1].toLowerCase());
    }
  }
  for (const host of hosts) {
    if (matchPattern(pattern, host)) return true;
    // A plain domain rule also covers its subdomains.
    if (!pattern.includes("*") && host.endsWith(`.${pattern.toLowerCase()}`)) return true;
  }
  return matchesTextPattern(pattern, argsJson, argStrings);
}

function ruleMatches(rule: PolicyRule, ctx: PolicyContext, argsJson: string, argStrings: string[]): boolean {
  if (rule.server !== undefined && rule.server !== "" && !matchPattern(rule.server, ctx.server)) return false;
  if (rule.tool !== undefined && rule.tool !== "" && !matchPattern(rule.tool, ctx.tool)) return false;
  if (rule.pathPattern && !matchesTextPattern(rule.pathPattern, argsJson, argStrings)) return false;
  if (rule.domain && !matchesDomain(rule.domain, argsJson, argStrings)) return false;
  if (rule.argPattern && !matchesTextPattern(rule.argPattern, argsJson, argStrings)) return false;
  return true;
}

const PRECEDENCE: Record<Effect, number> = { deny: 3, ask: 2, allow: 1 };

/**
 * Evaluate policy for one tool call. Among matching enabled rules the
 * strictest effect wins (deny > ask > allow); ties keep rule order. When
 * no rule matches, the risk score decides: 70 or above requires human
 * approval ("ask"), anything lower is allowed.
 */
export function evaluatePolicy(rules: PolicyRule[], ctx: PolicyContext): PolicyDecision {
  const argsJson = ctx.args === undefined ? "" : JSON.stringify(ctx.args) ?? "";
  const argStrings = collectStrings(ctx.args);

  let winner: PolicyRule | undefined;
  for (const rule of rules) {
    if (rule.enabled === false) continue;
    if (!ruleMatches(rule, ctx, argsJson, argStrings)) continue;
    if (!winner || PRECEDENCE[rule.effect] > PRECEDENCE[winner.effect]) {
      winner = rule;
    }
  }

  if (winner) {
    return {
      effect: winner.effect,
      reason: winner.reason ?? `Matched ${winner.effect} rule "${winner.id}" for ${ctx.server}/${ctx.tool}.`,
      ruleId: winner.id,
    };
  }

  const riskScore = ctx.riskScore ?? 0;
  if (riskScore >= 70) {
    return {
      effect: "ask",
      reason: `No policy rule matched; risk score ${riskScore} is at or above 70, so human approval is required.`,
    };
  }
  return {
    effect: "allow",
    reason: `No policy rule matched and risk score ${riskScore} is below 70; allowed by default.`,
  };
}
