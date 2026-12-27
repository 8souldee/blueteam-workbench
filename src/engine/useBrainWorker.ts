import { useEffect, useRef, useState } from 'react';
import BrainWorker from './brain.worker?worker&inline';
import { normalizeEvent, runBrainPipeline, runRuleTest } from './pipeline';
import type { BrainWorkerRequest, BrainWorkerResponse } from './brain.worker';
import type { BrainRule, BrainRunOptions, BrainSnapshot, RawEvent, RuleTestResult } from './types';

export function useBrainWorker(events: RawEvent[], opts: BrainRunOptions) {
  const workerRef = useRef<Worker | null>(null);
  const reqIdRef = useRef(0);
  const [workerMode, setWorkerMode] = useState<'worker' | 'inline'>('worker');
  const [snapshot, setSnapshot] = useState<BrainSnapshot>(() => runBrainPipeline(events, opts));
  const [ruleResults, setRuleResults] = useState<Record<string, RuleTestResult>>({});

  useEffect(() => {
    try {
      const worker = new BrainWorker();
      worker.onmessage = (evt: MessageEvent<BrainWorkerResponse>) => {
        const msg = evt.data;
        if (msg.kind === 'PIPELINE_RESULT') {
          if (msg.id === reqIdRef.current) {
            setSnapshot(msg.snapshot);
          }
        } else if (msg.kind === 'RULE_TEST_RESULT') {
          setRuleResults((prev) => ({ ...prev, [msg.result.ruleId]: msg.result }));
        }
      };
      worker.onerror = () => {
        setWorkerMode('inline');
        workerRef.current = null;
      };
      workerRef.current = worker;
      return () => {
        worker.terminate();
        workerRef.current = null;
      };
    } catch {
      setWorkerMode('inline');
      return undefined;
    }
  }, []);

  useEffect(() => {
    const id = ++reqIdRef.current;
    if (workerRef.current && workerMode === 'worker') {
      const req: BrainWorkerRequest = { kind: 'RUN_PIPELINE', id, events, opts };
      workerRef.current.postMessage(req);
    } else {
      setSnapshot(runBrainPipeline(events, opts));
    }
  }, [events, opts, workerMode]);

  const testRule = (rule: BrainRule) => {
    const id = reqIdRef.current;
    if (workerRef.current && workerMode === 'worker') {
      const req: BrainWorkerRequest = { kind: 'TEST_RULE', id, events, rule };
      workerRef.current.postMessage(req);
    } else {
      const res = runRuleTest(rule, events.map(normalizeEvent));
      setRuleResults((prev) => ({ ...prev, [res.ruleId]: res }));
    }
  };

  return { snapshot, ruleResults, testRule, workerMode };
}
