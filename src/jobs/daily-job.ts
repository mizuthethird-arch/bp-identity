import type { Logger } from 'pino';

const DAY_MS = 24 * 60 * 60 * 1000;

export interface DailyJobOptions {
  name: string;
  isOn: boolean;
  logger: Pick<Logger, 'info' | 'warn' | 'error'>;
  run: () => Promise<Record<string, number>>;
}

/** Runs a task at start and then once a day, and logs what it counted. A failed run waits for the next day. */
export function startDailyJob({ name, isOn, logger, run }: DailyJobOptions): {
  stop(): Promise<void>;
} {
  if (!isOn) {
    logger.warn({ job: name }, 'daily job is off');
    return { stop: () => Promise.resolve() };
  }
  const tick = (): Promise<void> =>
    run()
      .then((counts) => {
        logger.info({ job: name, ...counts }, 'daily job ran');
      })
      .catch((error: unknown) => {
        logger.error({ job: name, err: error }, 'daily job failed');
      });
  let running = tick();
  const timer = setInterval(() => {
    running = tick();
  }, DAY_MS);
  return {
    async stop() {
      clearInterval(timer);
      await running;
    },
  };
}
