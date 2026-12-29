/**
 * TypeScript surface for @strixgov/mcp-proxy.
 */

/** A child-process (stdio) upstream. */
export interface StdioUpstreamConfig {
  command: string;
  args?: string[];
  env?: Record<string, string>;
}

/** A hosted MCP server reached over Streamable HTTP. Credentials come from the environment. */
export interface HttpUpstreamConfig {
  url: string;
  headers?: Record<string, string | { fromEnv: string; prefix?: string }>;
  allowedOrigins?: string[];
  allowPrivateNetwork?: boolean;
  timeoutMs?: number;
}

export type UpstreamConfig = StdioUpstreamConfig | HttpUpstreamConfig;

export interface SecretScanningOptions {
  /** Credential-shaped strings in a call's arguments. Default "block". */
  arguments?: "block" | "warn" | "off";
  /** Credential-shaped strings in a tool's result. Default "warn". */
  results?: "redact" | "warn" | "off";
}

/** One constraint on a call's arguments; exactly one of the check fields besides `path`. */
export interface ArgumentRule {
  path: string;
  required?: true;
  max?: number;
  min?: number;
  maxLength?: number;
  in?: unknown[];
  pattern?: string;
  notPattern?: string;
  withinPath?: string;
}

export interface ConfigDescription {
  serverId: string;
  upstream: object;
  capabilityCount: number;
  policyDefault: string;
  approval: string;
  storagePath: string;
  toolPinning: string;
  hideDeniedTools: boolean;
  secretScanning: { arguments: string; results: string };
  argumentRuleTools: string[];
  auditLog: "off" | "file" | "storagePath";
  rateLimitedTools: string[];
  warnings: string[];
}

export interface ProxyOptions {
  upstream: UpstreamConfig;
  serverId?: string;
  capabilities?: Array<{ id: string; name: string; risk: string; mode: string; description?: string }>;
  policy?: {
    rules?: Record<string, "ALLOW" | "DENY" | "APPROVAL_REQUIRED">;
    riskOverrides?: Record<string, "ALLOW" | "DENY" | "APPROVAL_REQUIRED">;
    default?: "ALLOW" | "DENY";
  };
  approval?: {
    enabled?: boolean;
    prompt?: (cap: object, invocation: object, opts: object) => Promise<{ approved: boolean; approver?: string }>;
    /** JSON-config approver selector: "terminal" | "file" | "webhook" | "auto". */
    type?: "terminal" | "file" | "webhook" | "auto";
    autoApprove?: boolean;
    /** type "file" | "webhook": request/response directory (~ expanded). */
    requestDir?: string;
    /** type "webhook": Slack-compatible notification URL (http/https). Decision still flows via the response file. */
    webhookUrl?: string;
    timeoutMs?: number;
    pollIntervalMs?: number;
    /** An approving response must be signed by one of approverKeys. */
    requireSignedResponse?: boolean;
    approverKeys?: Array<{ publicKey: string; label?: string; kid?: string }>;
    /** Keep each signed approval in <storagePath>/signed-approvals.jsonl. Stores the call's arguments. */
    keepEvidence?: boolean;
  };
  storagePath?: string;
  keyPath?: string;
  toolPinning?: "block" | "warn" | "off";
  repinTools?: boolean;
  hideDeniedTools?: boolean;
  /** Keep LOW only for tools the capability list names with mode READ; everything else is at least MEDIUM. */
  classifiedReadsOnly?: boolean;
  rateLimits?: Record<string, { windowMs: number; max: number; perActor?: boolean }>;
  secretScanning?: false | SecretScanningOptions;
  argumentRules?: Record<string, ArgumentRule[]>;
  /** Hide personal data in results. `fields` are names in JSON results; `formats` default to all. */
  personalData?: false | { mode?: "redact" | "warn"; fields?: string[]; formats?: Array<"email" | "us_ssn" | "payment_card" | "phone"> };
  /** Second copy of each receipt's id and chain hash. Must be outside storagePath. */
  receiptWitnessFile?: string;
  /** Send the receipt id to the upstream in `_meta["com.strixgov/receipt-id"]`. */
  forwardReceiptId?: boolean;
  /** Append every audit event as one JSON line: true = <storagePath>/audit.jsonl, or a file path. */
  auditLog?: boolean | string;
  signingKey?: object;
  connectedMode?: false | { kernelUrl: string; apiKey: string; tenantId: string };
  onReceipt?: (receipt: object) => void;
  onAudit?: (event: { kind: string; detail: object }) => void;
  transport?: { kind: "stdio" } | { kind: "test"; [k: string]: unknown };
}

export interface ProxyHandle {
  stop(): Promise<void>;
  gateway: object;
  signingKey: object;
}

export interface ProxyConfigFile {
  serverId?: string;
  upstream: UpstreamConfig;
  capabilities?: string | Array<object>;
  policy?: ProxyOptions["policy"];
  approval?: ProxyOptions["approval"];
  storagePath?: string;
  keyPath?: string;
  toolPinning?: ProxyOptions["toolPinning"];
  hideDeniedTools?: boolean;
  classifiedReadsOnly?: boolean;
  /** Only `false` is accepted: never copy receipts to a hosted Strix, whatever the environment says. */
  connectedMode?: false;
  repinTools?: boolean;
  rateLimits?: ProxyOptions["rateLimits"];
  secretScanning?: ProxyOptions["secretScanning"];
  argumentRules?: ProxyOptions["argumentRules"];
  auditLog?: ProxyOptions["auditLog"];
}

export declare function startProxy(opts: ProxyOptions): Promise<ProxyHandle>;
export declare function loadConfig(filePath: string): Promise<ProxyConfigFile>;
export declare function resolveCapabilities(
  capabilities: string | Array<object> | undefined,
): Promise<Array<object> | undefined>;

export declare function describeConfig(cfg: ProxyConfigFile, capabilities?: Array<object>): ConfigDescription;
export declare function unknownConfigKeys(cfg: object): string[];

export declare const SECRET_IN_ARGUMENTS: "SECRET_IN_ARGUMENTS";
export declare const ARGUMENT_RULE_VIOLATION: "ARGUMENT_RULE_VIOLATION";
export declare const SECRET_PATTERNS: ReadonlyArray<{ name: string; re: RegExp }>;
export declare function scanValue(value: unknown): {
  findings: Array<{ pattern: string; path: string }>;
  complete: boolean;
};
export declare function redactText(text: string): { text: string; patterns: string[]; count: number };
export declare function redactValue(value: unknown): { value: unknown; patterns: string[]; count: number; complete: boolean };
export declare function createContentGuard(opts?: {
  secretScanning?: false | SecretScanningOptions;
  argumentRules?: Record<string, ArgumentRule[]>;
}): object;
