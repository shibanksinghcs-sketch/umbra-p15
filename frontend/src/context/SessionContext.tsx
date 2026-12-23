import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { fetchSessions } from "../api/client";
import type { ReplaySpeed, SessionRecord } from "../types/umbra";

interface SessionContextValue {
  sessions: SessionRecord[];
  selectedSessionId: string;
  selectedSession: SessionRecord | null;
  speed: ReplaySpeed;
  setSelectedSessionId: (id: string) => void;
  setSpeed: (speed: ReplaySpeed) => void;
  refreshSessions: () => Promise<SessionRecord[]>;
  updateSessionInList: (record: SessionRecord) => void;
}

const SessionContext = createContext<SessionContextValue | null>(null);

export function useSessionContext(): SessionContextValue {
  const ctx = useContext(SessionContext);
  if (!ctx) {
    throw new Error("useSessionContext must be used inside SessionProvider");
  }
  return ctx;
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [sessions, setSessions] = useState<SessionRecord[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<string>("");
  const [speed, setSpeed] = useState<ReplaySpeed>("max");

  const refreshSessions = useCallback(async (): Promise<SessionRecord[]> => {
    try {
      const list = await fetchSessions(50, 0);
      setSessions(list);
      setSelectedSessionId((prev) => {
        if (prev && list.some((s) => s.session_id === prev)) {
          return prev;
        }
        return list[0]?.session_id ?? "";
      });
      return list;
    } catch {
      return [];
    }
  }, []);

  const updateSessionInList = useCallback((record: SessionRecord) => {
    setSessions((prev) => {
      const idx = prev.findIndex((s) => s.session_id === record.session_id);
      if (idx === -1) {
        return [record, ...prev];
      }
      const next = [...prev];
      next[idx] = record;
      return next;
    });
  }, []);

  useEffect(() => {
    void refreshSessions();
  }, [refreshSessions]);

  const selectedSession = useMemo(
    () => sessions.find((s) => s.session_id === selectedSessionId) ?? null,
    [sessions, selectedSessionId]
  );

  const value = useMemo<SessionContextValue>(
    () => ({
      sessions,
      selectedSessionId,
      selectedSession,
      speed,
      setSelectedSessionId,
      setSpeed,
      refreshSessions,
      updateSessionInList,
    }),
    [sessions, selectedSessionId, selectedSession, speed, refreshSessions, updateSessionInList]
  );

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}
