import type { UnlistenFn } from "@tauri-apps/api/event";

// Tauri currently returns an async function despite the void unlisten signature.
async function releaseListener(unlisten: UnlistenFn) {
  try {
    await unlisten();
  } catch {
    console.warn("[ai-security-scanner] could not remove a native status listener");
  }
}

interface BufferedEventSubscriptionOptions<EventName extends string, Payload, Context, Value> {
  eventNames: readonly EventName[];
  loadContext: () => Promise<Context>;
  listen: (eventName: EventName, handler: (payload: Payload) => void) => Promise<UnlistenFn>;
  adapt: (payload: Payload, context: Context) => Value;
  handle: (value: Value, eventName: EventName) => void;
}

interface SubscriptionReconciliationOptions {
  subscriptions: readonly (() => Promise<UnlistenFn>)[];
  reconcile: () => Promise<void>;
}

export interface SubscriptionReconciliation {
  close: UnlistenFn;
  ready: Promise<void>;
}

function registerListeners(subscriptions: SubscriptionReconciliationOptions["subscriptions"]) {
  let closed = false;
  const unlisteners: UnlistenFn[] = [];
  const close = () => {
    if (closed) return;
    closed = true;
    unlisteners.splice(0).forEach(releaseListener);
  };

  const registrations = subscriptions.map(async (subscribe) => {
    const unlisten = await subscribe();
    if (closed) void releaseListener(unlisten);
    else unlisteners.push(unlisten);
  });
  return { close, ready: Promise.all(registrations), get closed() { return closed; } };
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
  const ready = listeners.ready
    .then(async () => {
      if (!listeners.closed) await options.reconcile();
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
  let closed = false;
  let contextReady = false;
  let context: Context;
  const buffered: Array<{ eventName: EventName; payload: Payload }> = [];
  const listeners = registerListeners(options.eventNames.map((eventName) =>
    () => options.listen(eventName, (payload) => {
      if (closed) return;
      if (!contextReady) {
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

  try {
    const [, loaded] = await Promise.all([listeners.ready, Promise.resolve().then(options.loadContext)]);
    context = loaded;
    contextReady = true;
    for (const event of buffered.splice(0)) {
      options.handle(options.adapt(event.payload, context), event.eventName);
    }
    return close;
  } catch (error) {
    close();
    throw error;
  }
}
