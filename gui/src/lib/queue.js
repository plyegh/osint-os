// Everything that is started runs one after the other (contract 0.9.0, D6): what is started while something runs waits
// behind it, nothing is dropped, and what was not done is handed back at the end.

/** `run(job)` resolves to the ended run, to null when it could not be started or followed, to false when it was refused
 *  and doing it again is of no use. A job has at least {case}.
 *  `onChange({i, n, job, waiting})`, null when nothing runs; `onEnd({done: [{job, run}], left: [job]})`. */
export function createQueue({ run, onChange, onEnd }) {
  let waiting = [];
  let done = [];
  let left = [];
  let started = 0;
  let current = null;
  let stops = 0;
  const tell = () => onChange(current && { i: started, n: started + waiting.length, job: current, waiting: [...waiting] });

  async function work() {
    while (waiting.length) {
      current = waiting.shift();
      started += 1;
      tell();
      const job = current;
      const ended = await run(job).catch(() => null);
      if (ended) done.push({ job, run: ended });
      else if (ended !== false) left.push(job);
    }
    const all = { done, left };
    current = null;
    [done, left, started] = [[], [], 0];
    tell();
    onEnd(all);
  }

  return {
    get busy() { return !!current; },
    /** Counts the calls of stop(): who prepares jobs can see that everything was stopped in the meantime. */
    get stops() { return stops; },
    /** Returns how many are in front of them. */
    add(jobs) {
      const front = current ? 1 + waiting.length : 0;
      waiting.push(...jobs);
      if (current) tell(); else if (waiting.length) work();
      return front;
    },
    /** Nothing that waits is started; the caller ends the one that runs. */
    stop() {
      stops += 1;
      left.push(...waiting);
      waiting = [];
      if (current) tell();
    },
    /** The case is gone: its jobs cannot be done any more. */
    drop(caseName) {
      waiting = waiting.filter((j) => j.case !== caseName);
      if (current) tell();
    },
    /** The same job is running or waiting: doing it twice in a row tells nothing new. */
    has: (job) => [current, ...waiting].some((j) => j && j.case === job.case && j.kind === job.kind && JSON.stringify(j.body) === JSON.stringify(job.body)),
    holds: (caseName) => current?.case === caseName || waiting.some((j) => j.case === caseName),
  };
}
