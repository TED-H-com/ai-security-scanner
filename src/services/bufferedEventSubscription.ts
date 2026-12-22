import type { UnlistenFn } from "@tauri-apps/api/event";
import { observePromiseWithin } from "./boundedReadOnly.ts";

const MAX_PENDING_EVENTS = 64;
const STARTUP_TIMEOUT_MS = 30_000;

async function awaitStartup<T>(startup: Promise<T>): Promise<T> {
  const result = await observePromiseWithin(startup, STARTUP_TIMEOUT_MS);
  if (result.outcome === "timed_out") throw new Error("Native status registration timed out");
  if (result.outcome === "failed") throw result.error;
  return result.value;
}

// Tauri currently returns an async function despite the void unlisten signature.
async function releaseListener(unlisten: UnlistenFn) {
  try {
    await unlisten();
  } catch {
    console.warn("[ai-security-scanner] could not remove a native status listener");
  }
}

interface BufferedEventSubscriptionOptions<EventName extends string, Payload, Context, Value> {
  signal?: AbortSignal;
  eventNames: readonly EventName[];
  loadContext: () => Promise<Context>;
  listen: (eventName: EventName, handler: (payload: Payload) => void) => Promise<UnlistenFn>;
  adapt: (payload: Payload, context: Context) => Value;
  handle: (value: Value, eventName: EventName) => void;
}

interface SubscriptionReconciliationOptions {
  subscriptions: readonly ((signal: AbortSignal) => Promise<UnlistenFn>)[];
  reconcile: () => Promise<void>;
}

export interface SubscriptionReconciliation {
  close: UnlistenFn;
  ready: Promise<void>;
}

function registerListeners(subscriptions: SubscriptionReconciliationOptions["subscriptions"]) {
  const controller = new AbortController();
  const unlisteners: UnlistenFn[] = [];
  const close = () => {
    if (controller.signal.aborted) return;
    controller.abort();
    unlisteners.splice(0).forEach(releaseListener);
  };

  const registrations = subscriptions.map(async (subscribe) => {
    const unlisten = await subscribe(controller.signal);
    if (controller.signal.aborted) void releaseListener(unlisten);
    else unlisteners.push(unlisten);
  });
  return { close, ready: Promise.all(registrations), signal: controller.signal };
}

/**
 * Starts every native registration together, exposes synchronous cleanup, and
 * performs one startup reconciliation only after every operating-system
 * listener exists. Registrations that resolve after cleanup immediately
 * unlisten themselves, including the partial-registration failure path.
 */
export function subscribeAllThenReconcile(
  options: SubscriptionReconciliationOptions,
): SubscriptionReconciliation {
  const listeners = registerListeners(options.subscriptions);
  const closed = new Promise<void>((resolve) => {
    listeners.signal.addEventListener("abort", () => resolve(), { once: true });
  });
  const ready = awaitStartup(Promise.race([listeners.ready, closed]))
    .then(async () => {
      if (!listeners.signal.aborted) await options.reconcile();
    })
    .catch((error: unknown) => {
      listeners.close();
      throw error;
    });

  return { close: listeners.close, ready };
}

/**
 * Registers every listener concurrently and buffers events until the context
 * required to adapt them is ready. Callers should still reconcile from their
 * authoritative store after this promise resolves: events emitted before an
 * operating-system listener existed cannot be replayed by the event bus.
 */
export async function subscribeBufferedEvents<EventName extends string, Payload, Context, Value>(
  options: BufferedEventSubscriptionOptions<EventName, Payload, Context, Value>,
): Promise<UnlistenFn> {
  const { signal } = options;
  if (signal?.aborted) return () => undefined;
  let closed = false;
  let contextReady = false;
  let context: Context;
  let overflow!: (reason: Error) => void;
  const overflowed = new Promise<never>((_, reject) => { overflow = reject; });
  const buffered: Array<{ eventName: EventName; payload: Payload }> = [];
  const listeners = registerListeners(options.eventNames.map((eventName) =>
    () => options.listen(eventName, (payload) => {
      if (closed) return;
      if (!contextReady) {
        if (buffered.length >= MAX_PENDING_EVENTS) {
          closed = true;
          overflow(new Error("Native status has too many pending case events"));
          return;
        }
        buffered.push({ eventName, payload });
        return;
      }
      options.handle(options.adapt(payload, context), eventName);
    }),
  ));
  const close = () => {
    closed = true;
    buffered.length = 0;
    listeners.close();
  };

  let cancel: () => void;
  const cancelled = new Promise<undefined>((resolve) => {
    cancel = () => {
      close();
      resolve(undefined);
    };
    if (signal?.aborted) cancel();
    else signal?.addEventListener("abort", cancel, { once: true });
  });
  try {
    const startup = Promise.all([listeners.ready, Promise.resolve().then(options.loadContext)]);
    const result = await awaitStartup(Promise.race([startup, cancelled, overflowed]));
    if (!result || closed) return close;
    context = result[1];
    contextReady = true;
    for (const event of buffered.splice(0)) {
      options.handle(options.adapt(event.payload, context), event.eventName);
    }
    return close;
  } catch (error) {
    close();
    throw error;
  } finally {
    signal?.removeEventListener("abort", cancel!);
  }
}
