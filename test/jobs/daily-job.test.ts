import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { startDailyJob } from '../../src/jobs/daily-job.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };

beforeEach(() => {
  vi.useFakeTimers();
  vi.clearAllMocks();
});
afterEach(() => {
  vi.useRealTimers();
});

describe('startDailyJob', () => {
  it('runs at start and once a day, and logs the counts', async () => {
    const run = vi.fn().mockResolvedValue({ deleted: 2 });
    const job = startDailyJob({ name: 'retention', isOn: true, logger, run });
    await vi.advanceTimersByTimeAsync(DAY_MS - 1);
    expect(run).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(run).toHaveBeenCalledTimes(2);
    expect(logger.info).toHaveBeenCalledWith({ job: 'retention', deleted: 2 }, 'daily job ran');
    await job.stop();
  });

  it('logs a failed run and tries again the next day', async () => {
    const failure = new Error('no database');
    const run = vi.fn().mockRejectedValueOnce(failure).mockResolvedValue({ deleted: 0 });
    const job = startDailyJob({ name: 'retention', isOn: true, logger, run });
    await vi.advanceTimersByTimeAsync(DAY_MS);
    expect(logger.error).toHaveBeenCalledWith(
      { job: 'retention', err: failure },
      'daily job failed',
    );
    expect(run).toHaveBeenCalledTimes(2);
    await job.stop();
  });

  it('waits for the open run when it stops, and never runs again', async () => {
    let finish: (counts: Record<string, number>) => void = () => undefined;
    const run = vi.fn(() => new Promise<Record<string, number>>((resolve) => (finish = resolve)));
    const job = startDailyJob({ name: 'retention', isOn: true, logger, run });
    let isStopped = false;
    const stopped = job.stop().then(() => (isStopped = true));
    await vi.advanceTimersByTimeAsync(0);
    expect(isStopped).toBe(false);
    finish({ deleted: 1 });
    await stopped;
    await vi.advanceTimersByTimeAsync(2 * DAY_MS);
    expect(run).toHaveBeenCalledTimes(1);
  });

  it('never runs when it is off, and says so in the log', async () => {
    const run = vi.fn();
    const job = startDailyJob({ name: 'retention', isOn: false, logger, run });
    await vi.advanceTimersByTimeAsync(2 * DAY_MS);
    await job.stop();
    expect(run).not.toHaveBeenCalled();
    expect(logger.warn).toHaveBeenCalledWith({ job: 'retention' }, 'daily job is off');
  });
});
