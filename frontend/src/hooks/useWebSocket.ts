import { useEffect, useRef, useState } from "react";

export type WsConnectionState = "connecting" | "open" | "reconnecting" | "closed";

export function buildWsUrl(path: string): string {
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${protocol}//${window.location.host}${path}`;
}

export function useReconnectingWebSocket<T>(
  path: string,
  onMessage: (payload: T) => void,
  enabled = true
): WsConnectionState {
  const [state, setState] = useState<WsConnectionState>(enabled ? "connecting" : "closed");
  const handlerRef = useRef(onMessage);
  handlerRef.current = onMessage;

  useEffect(() => {
    if (!enabled) {
      setState("closed");
      return;
    }

    let disposed = false;
    let attempt = 0;
    let timer: number | null = null;
    let socket: WebSocket | null = null;

    const connect = () => {
      if (disposed) return;
      setState(attempt === 0 ? "connecting" : "reconnecting");
      socket = new WebSocket(buildWsUrl(path));

      socket.onopen = () => {
        if (disposed) return;
        attempt = 0;
        setState("open");
      };

      socket.onmessage = (event: MessageEvent<string>) => {
        if (disposed) return;
        try {
          const parsed = JSON.parse(event.data) as T;
          handlerRef.current(parsed);
        } catch {
          // Ignore malformed JSON frames
        }
      };

      socket.onerror = () => {
        // Closed handler handles reconnect
      };

      socket.onclose = () => {
        if (disposed) {
          setState("closed");
          return;
        }
        attempt += 1;
        setState("reconnecting");
        const delayMs = Math.min(8000, 1000 * 2 ** Math.min(attempt - 1, 3));
        timer = window.setTimeout(connect, delayMs);
      };
    };

    connect();

    return () => {
      disposed = true;
      if (timer !== null) {
        window.clearTimeout(timer);
      }
      if (socket && socket.readyState <= WebSocket.OPEN) {
        socket.close();
      }
      setState("closed");
    };
  }, [path, enabled]);

  return state;
}
