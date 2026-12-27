/**
 * Pure TypeScript types for the deterministic Live Automation Brain engine.
 * Zero React imports so the engine runs cleanly in a Web Worker and Vitest.
 */

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type EventFeed = 'network' | 'system' | 'custom' | 'cloud' | 'memory';
export type ContainmentActionType =
  | 'isolate_host'
  | 'block_domain'
  | 'kill_process'
  | 'disable_account';

export type RuleField = 'summary' | 'raw' | 'source' | 'host' | 'feed' | 'combined';
export type RuleOperator = 'contains' | 'regex' | 'equals';

export interface RawEvent {
  id: string;
  ts: string;
  feed: EventFeed;
  severity: Severity;
  host: string;
  source: string;
  summary: string;
  raw: string;
}

export interface NormalizedEvent {
  id: string;
  ts: string;
  feed: EventFeed;
  severity: Severity;
  host: string;
  source: string;
  summary: string;
  raw: string;
  // ECS-lite normalized entities
  user?: string;
  pid?: string;
  processName?: string;
  srcIp?: string;
  dstIp?: string;
  dstPort?: string;
  domain?: string;
  hash?: string;
  hasBase64: boolean;
  baseScore: number;
  visible: boolean;
  caughtByRuleIds: string[];
  blindReason?: string;
  storyId?: string;
}

export interface BlindSpotSwitch {
  id: string;
  label: string;
  category: 'Endpoint' | 'Network' | 'SIEM' | 'Cloud' | 'Lateral';
  pattern: string;
  defaultOn: boolean;
  blindNote: string;
}

export interface BrainRule {
  id: string;
  name: string;
  enabled: boolean;
  field: RuleField;
  operator: RuleOperator;
  pattern: string;
  severity: Severity;
  scoreDelta: number;
  mitre: string;
  actionType: ContainmentActionType;
  actionTargetHint: string;
  rationale: string;
}

export interface ScoreFactor {
  label: string;
  points: number;
}

export interface CorrelationStory {
  id: string;
  title: string;
  pivotKey: string;
  host: string;
  riskScore: number;
  maxSeverity: Severity;
  eventIds: string[];
  mitreTechniques: string[];
  matchedRuleIds: string[];
  summary: string;
}

export type DecisionStatus = 'pending' | 'approved' | 'rejected' | 'reverted';

export interface BrainDecision {
  id: string;
  storyId: string;
  ruleId: string;
  ruleName: string;
  actionType: ContainmentActionType;
  actionLabel: string;
  target: string;
  mitre: string;
  severity: Severity;
  evidenceIds: string[];
  riskScore: number;
  scoreBreakdown: ScoreFactor[];
  rationale: string;
  whatWouldChange: string;
  status: DecisionStatus;
}

export interface AuditEntry {
  id: string;
  ts: string;
  actor: 'analyst' | 'engine';
  action: string;
  target: string;
  outcome: 'approved' | 'rejected' | 'reverted' | 'rule_test' | 'info';
  note: string;
}

export interface RuleTestResult {
  ruleId: string;
  hits: number;
  misses: number;
  falsePositives: number;
  hitIds: string[];
  missIds: string[];
  fpIds: string[];
}

export interface PipelineCounts {
  ingest: number;
  normalize: number;
  correlate: number;
  score: number;
  decide: number;
  propose: number;
  pending: number;
  acted: number;
  reported: number;
}

export interface AutoTriageStep {
  step: number;
  title: string;
  status: 'complete' | 'attention' | 'waiting';
  detail: string;
}

export interface BrainRunOptions {
  cursor: number;
  switches: Record<string, boolean>;
  rules: BrainRule[];
  decisionStates: Record<string, DecisionStatus>;
}

export interface BrainSnapshot {
  cursor: number;
  totalEvents: number;
  visibleEvents: NormalizedEvent[];
  hiddenEvents: NormalizedEvent[];
  windowEvents: NormalizedEvent[];
  stories: CorrelationStory[];
  decisions: BrainDecision[];
  pipelineCounts: PipelineCounts;
  detectionRate: number;
  caughtThreats: number;
  totalThreats: number;
  blindThreats: number;
  autoTriage: AutoTriageStep[];
  reportSummary: string;
}
