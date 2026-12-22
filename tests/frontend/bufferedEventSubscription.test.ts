import assert from "node:assert/strict";
import test from "node:test";

import {
  subscribeAllThenReconcile,
  subscribeBufferedEvents,
} from "../../src/services/bufferedEventSubscription.ts";

const deferred = <T,>() => {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((promiseResolve, promiseReject) => {
    resolve = promiseResolve;
    reject = promiseReject;
  });
  return { promise, resolve, reject };
};

test("scan listeners register together and replay events buffered while manifests load", async () => {
  type EventName = "progress" | "finished";
  const context = deferred<string>();
  const registrations = {
    progress: deferred<() => void>(),
    finished: deferred<() => void>(),
  };
  const callbacks = new Map<EventName, (payload: number) => void>();
  const requested: EventName[] = [];
  const handled: string[] = [];
  const cleaned: EventName[] = [];

  const subscription = subscribeBufferedEvents({
    eventNames: ["progress", "finished"] as const,
    loadContext: () => context.promise,
    listen: (eventName, handler) => {
      requested.push(eventName);
      callbacks.set(eventName, handler);
      return registrations[eventName].promise;
    },
    adapt: (payload, manifestContext) => `${manifestContext}:${payload}`,
    handle: (value, eventName) => handled.push(`${eventName}:${value}`),
  });

  await Promise.resolve();
  assert.deepEqual(requested, ["progress", "finished"], "neither listener waits for the other");
  callbacks.get("progress")?.(10);
  callbacks.get("finished")?.(100);
  assert.deepEqual(handled, [], "events wait until their adaptation context is ready");

  context.resolve("manifest-v1");
  registrations.progress.resolve(() => cleaned.push("progress"));
  registrations.finished.resolve(() => cleaned.push("finished"));
  const unlisten = await subscription;
  assert.deepEqual(handled, [
    "progress:manifest-v1:10",
    "finished:manifest-v1:100",
  ]);

  callbacks.get("progress")?.(20);
  assert.equal(handled.at(-1), "progress:manifest-v1:20");
  unlisten();
  callbacks.get("finished")?.(200);
  assert.deepEqual(cleaned.sort(), ["finished", "progress"]);
  assert.equal(handled.at(-1), "progress:manifest-v1:20", "closed listeners ignore late callbacks");
});

test("a partial listener-registration failure cleans up every listener that did register", async () => {
  let cleaned = 0;
  await assert.rejects(
    subscribeBufferedEvents({
      eventNames: ["progress", "finished"] as const,
      loadContext: async () => "manifest-v1",
      listen: async (eventName, _handler: (payload: number) => void) => {
        if (eventName === "finished") throw new Error("registration failed");
        return () => { cleaned += 1; };
      },
      adapt: (payload, context) => `${context}:${payload}`,
      handle: () => undefined,
    }),
    /registration failed/u,
  );
  assert.equal(cleaned, 1);
});

test("startup reconciliation waits for run, coverage, and bootstrap listeners", async () => {
  const registrations = {
    run: deferred<() => void>(),
    coverage: deferred<() => void>(),
    bootstrap: deferred<() => void>(),
  };
  const requested: string[] = [];
  const cleaned: string[] = [];
  const reconciledStates: string[] = [];
  let authoritativeState = "runtime-needs-repair";

  const lifecycle = subscribeAllThenReconcile({
    subscriptions: Object.entries(registrations).map(([name, registration]) => () => {
      requested.push(name);
      return registration.promise;
    }),
    reconcile: async () => {
      reconciledStates.push(authoritativeState);
    },
  });

  assert.deepEqual(requested, ["run", "coverage", "bootstrap"], "all registrations start together");
  registrations.run.resolve(() => cleaned.push("run"));
  registrations.coverage.resolve(() => cleaned.push("coverage"));
  authoritativeState = "runtime-ready"; // Bootstrap changed while its listener did not yet exist.
  await Promise.resolve();
  assert.deepEqual(reconciledStates, [], "no early snapshot read can miss the bootstrap transition");

  registrations.bootstrap.resolve(() => cleaned.push("bootstrap"));
  await lifecycle.ready;
  assert.deepEqual(reconciledStates, ["runtime-ready"]);

  lifecycle.close();
  assert.deepEqual(cleaned.sort(), ["bootstrap", "coverage", "run"]);
});

test("closing during registration unlistens both ready and late subscriptions without reconciling", async () => {
  const early = deferred<() => void>();
  const late = deferred<() => void>();
  const cleaned: string[] = [];
  let reconciliations = 0;
  const lifecycle = subscribeAllThenReconcile({
    subscriptions: [() => early.promise, () => late.promise],
    reconcile: async () => { reconciliations += 1; },
  });

  early.resolve(() => cleaned.push("early"));
  await Promise.resolve();
  lifecycle.close();
  late.resolve(() => cleaned.push("late"));
  await lifecycle.ready;

  assert.deepEqual(cleaned.sort(), ["early", "late"]);
  assert.equal(reconciliations, 0);
});

test("one broken native teardown does not strand siblings or mask the startup error", async (t) => {
  const warning = t.mock.method(console, "warn", () => undefined);
  let cleaned = 0;
  const lifecycle = subscribeAllThenReconcile({
    subscriptions: [
      async () => () => { throw new Error("sync teardown"); },
      async () => async () => { throw new Error("async teardown"); },
      async () => () => { cleaned += 1; },
    ],
    reconcile: async () => { throw new Error("read failed"); },
  });
  await assert.rejects(lifecycle.ready, /read failed/u);
  lifecycle.close();
  assert.equal(cleaned, 1);
  assert.equal(warning.mock.callCount(), 2);
});

test("a failed registration releases siblings even while context or other listeners are pending", async () => {
  for (const failing of ["context", "listener"]) {
    const pending = deferred<() => void>();
    const never = deferred<string>();
    const failure = new Error(failing);
    let cleaned = 0;
    const subscription = subscribeBufferedEvents({
      eventNames: ["early", "late", "other"],
      loadContext: () => failing === "context" ? Promise.reject(failure) : never.promise,
      listen: async (name) => {
        if (name === "early") return () => { cleaned += 1; };
        if (name === "other" && failing === "listener") throw failure;
        return pending.promise;
      },
      adapt: () => 1,
      handle: () => assert.fail("failed subscriptions cannot deliver events"),
    });
    await assert.rejects(subscription, (error) => error === failure);
    assert.equal(cleaned, 1);
    pending.resolve(() => { cleaned += 1; });
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(cleaned, failing === "context" ? 3 : 2);
  }
});

test("closing the desktop cancels pending scan setup without waiting for manifests", { timeout: 2000 }, async () => {
  const never = deferred<string>();
  let cleaned = 0;
  let emitted = 0;
  const lifecycle = subscribeAllThenReconcile({
    subscriptions: [
      (signal) => subscribeBufferedEvents({
        signal,
        eventNames: ["progress", "finished"],
        loadContext: () => never.promise,
        listen: async (_event, callback) => {
          callback(1);
          return () => { cleaned += 1; };
        },
        adapt: () => 1,
        handle: () => { emitted += 1; },
      }),
    ],
    reconcile: async () => assert.fail("cannot read state after unmount"),
  });
  await new Promise<void>((resolve) => setImmediate(resolve));
  lifecycle.close();
  assert.equal(cleaned, 2);
  await lifecycle.ready;
  never.resolve("late");
  await new Promise<void>((resolve) => setImmediate(resolve));
  assert.equal(emitted, 0);
  assert.equal(cleaned, 2);
});

test("startup rejects excess case snapshots and releases both listeners", { timeout: 2000 }, async () => {
  const never = deferred<string>();
  let cleaned = 0;
  const subscription = subscribeBufferedEvents({
    eventNames: ["progress", "finished"],
    listen: async (event, emit) => {
      if (event === "progress") for (let i = 0; i < 65; i++) emit(i);
      return () => { cleaned += 1; };
    },
    loadContext: () => never.promise,
    adapt: () => 1,
    handle: () => assert.fail("overflow cannot be reported as complete"),
  });
  await assert.rejects(subscription, /too many pending/u);
  assert.equal(cleaned, 2);
});

test("a stalled native listener times out and is removed if it eventually registers", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const late = deferred<() => void>();
  let cleaned = 0;
  const lifecycle = subscribeAllThenReconcile({
    subscriptions: [async () => () => { cleaned += 1; }, () => late.promise],
    reconcile: async () => assert.fail("not ready"),
  });
  t.mock.timers.tick(30000);
  await assert.rejects(lifecycle.ready, /timed out/u);
  assert.equal(cleaned, 1);
  late.resolve(() => { cleaned += 1; });
  await new Promise<void>((resolve) => setImmediate(resolve));
  assert.equal(cleaned, 2);
});
