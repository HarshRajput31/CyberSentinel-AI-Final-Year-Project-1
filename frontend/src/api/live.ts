// Typed client for live telemetry + monitoring mode (live-data integration).
import { request } from "./http";

export type MonitoringMode = "live" | "demo" | "hybrid";

export interface LiveSource {
  source_type: string;
  status: "connected" | "not_connected";
  event_count: number;
  last_seen: string | null;
  collector: string | null;
}

export interface LiveStatus {
  mode: MonitoringMode;
  live_events: number;
  synthetic_events: number;
  sources: LiveSource[];
}

export const live = {
  getMode: () => request<{ mode: MonitoringMode; modes: MonitoringMode[] }>("/live/mode"),
  setMode: (mode: MonitoringMode) =>
    request<{ mode: MonitoringMode }>("/live/mode", { method: "PUT", body: JSON.stringify({ mode }) }),
  status: () => request<LiveStatus>("/live/status"),
};
