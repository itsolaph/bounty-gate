// Retry with exponential backoff for flaky public-node calls (HTTP 502 / UNAVAILABLE / timeouts).
const TRANSIENT = /502|503|504|UNAVAILABLE|DEADLINE_EXCEEDED|ECONNRESET|ETIMEDOUT|EAI_AGAIN|socket hang up|fetch failed|Bad Gateway|RST_STREAM|INTERNAL: Received/i;

export function isTransient(err) {
  return TRANSIENT.test(String(err?.message ?? err)) || TRANSIENT.test(String(err?.code ?? ''));
}

export async function withRetry(fn, { attempts = 6, baseMs = 800, label = 'call', onRetry } = {}) {
  let last;
  for (let i = 0; i < attempts; i++) {
    try {
      return await fn(i);
    } catch (err) {
      last = err;
      if (!isTransient(err) || i === attempts - 1) throw err;
      const wait = baseMs * 2 ** i + Math.floor(Math.random() * 250);
      onRetry?.(err, i, wait, label);
      await new Promise((r) => setTimeout(r, wait));
    }
  }
  throw last;
}

/** Runs async tasks one at a time (used for every transaction sent from one account). */
export function serialQueue() {
  let tail = Promise.resolve();
  return (task) => {
    const run = tail.then(task, task);
    tail = run.catch(() => {});
    return run;
  };
}
