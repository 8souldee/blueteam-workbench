import { normalizeEvent, runBrainPipeline, runRuleTest } from './pipeline';
import type { BrainRule, BrainRunOptions, BrainSnapshot, RawEvent, RuleTestResult } from './types';

export type BrainWorkerRequest =
  | { kind: 'RUN_PIPELINE'; id: number; events: RawEvent[]; opts: BrainRunOptions }
  | { kind: 'TEST_RULE'; id: number; events: RawEvent[]; rule: BrainRule };

export type BrainWorkerResponse =
  | { kind: 'PIPELINE_RESULT'; id: number; snapshot: BrainSnapshot }
  | { kind: 'RULE_TEST_RESULT'; id: number; result: RuleTestResult };

self.onmessage = (evt: MessageEvent<BrainWorkerRequest>) => {
  const msg = evt.data;
  if (msg.kind === 'RUN_PIPELINE') {
    const snapshot = runBrainPipeline(msg.events, msg.opts);
    const response: BrainWorkerResponse = { kind: 'PIPELINE_RESULT', id: msg.id, snapshot };
    self.postMessage(response);
  } else if (msg.kind === 'TEST_RULE') {
    const normalized = msg.events.map(normalizeEvent);
    const result = runRuleTest(msg.rule, normalized);
    const response: BrainWorkerResponse = { kind: 'RULE_TEST_RESULT', id: msg.id, result };
    self.postMessage(response);
  }
};
