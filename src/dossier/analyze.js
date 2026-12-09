import { check } from '../contracts.js';
import {
  emptyEngine, finalizeReport, loadCase, runEngine,
} from './engine.js';

export async function analyze(manifestPath, observe) {
  const testCase = await loadCase(manifestPath);
  const engine = emptyEngine(testCase.policy);
  const { scanner } = await runEngine({
    tracePath: testCase.tracePath,
    policy: testCase.policy,
    images: testCase.images,
    engine,
    observe,
  });
  try {
    check(scanner.sealed, '采集缺少封存记录');
    const { report } = finalizeReport({
      scanner, images: testCase.images, policy: testCase.policy, engine,
    });
    return report;
  } finally {
    await scanner.close();
  }
}
