import { useMemo, useState, type MouseEvent } from "react";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Eraser,
  Gauge,
  Layers,
  Radio,
  Rows2,
  Shield,
  Timer,
} from "lucide-react";
import type { RuntimeTelemetry } from "../types";

export interface SpeedSample {
  totalBps: number;
  proxyBps: number;
  up: number;
  down: number;
  proxyUp: number;
  proxyDown: number;
}

export interface TelemetryRibbonProps {
  connected: boolean;
  activeNodeName?: string;
  tunActive: boolean;
  telemetry: RuntimeTelemetry;
  history: SpeedSample[];
  onCloseConnections: () => void;
}

interface NormalizedSample {
  totalBps: number;
  proxyBps: number;
  up: number;
  down: number;
  proxyUp: number;
  proxyDown: number;
}

interface SplinePoint {
  x: number;
  y: number;
}

interface SplineGeometry {
  linePath: string;
  areaPath: string;
  points: SplinePoint[];
  lastPoint: SplinePoint;
}

export function formatBytes(bytes: number): string {
  const safe = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  if (safe < 1024) return `${Math.round(safe)} B`;
  if (safe < 1024 * 1024) return `${(safe / 1024).toFixed(1)} KB`;
  if (safe < 1024 * 1024 * 1024) return `${(safe / (1024 * 1024)).toFixed(2)} MB`;
  return `${(safe / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatRate(bps: number): string {
  return `${formatBytes(bps)}/s`;
}

function formatUptime(secs: number): string {
  const safe = Math.max(0, Math.floor(Number.isFinite(secs) ? secs : 0));
  const h = Math.floor(safe / 3600);
  const m = Math.floor((safe % 3600) / 60);
  const s = safe % 60;
  return `T+${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function pressurePhase(q: number, connected: boolean): { label: string; color: string } {
  if (!connected) return { label: "STANDBY · 待命", color: "var(--mq-ink-3)" };
  if (q >= 72) return { label: "MAX-Q PEAK · 突破最大动压", color: "var(--mq-accent-ink)" };
  if (q >= 35) return { label: "TRANSONIC · 高速巡航", color: "var(--mq-accent)" };
  return { label: "ORBIT NOMINAL · 平稳在轨", color: "var(--mq-ok)" };
}

function clamp(v: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, v));
}

function normalizeSample(sample?: Partial<SpeedSample>): NormalizedSample {
  const up = Math.max(0, Number.isFinite(sample?.up) ? Number(sample?.up) : 0);
  const down = Math.max(0, Number.isFinite(sample?.down) ? Number(sample?.down) : 0);
  const proxyUp = Math.max(0, Number.isFinite(sample?.proxyUp) ? Number(sample?.proxyUp) : 0);
  const proxyDown = Math.max(0, Number.isFinite(sample?.proxyDown) ? Number(sample?.proxyDown) : 0);
  const totalBps = Math.max(
    0,
    Number.isFinite(sample?.totalBps) ? Number(sample?.totalBps) : up + down
  );
  const proxyBps = Math.max(
    0,
    Number.isFinite(sample?.proxyBps) ? Number(sample?.proxyBps) : proxyUp + proxyDown
  );
  return { totalBps, proxyBps, up, down, proxyUp, proxyDown };
}

/**
 * Clamped Catmull-Rom to cubic Bezier spline builder.
 * Guarantees smooth aerodynamic curves with zero overshoot below baseline or above local extrema.
 */
function buildAerodynamicSpline(
  values: number[],
  maxVal: number,
  w: number,
  h: number,
  padTop = 8,
  padBottom = 5
): SplineGeometry {
  const safeValues = values.length >= 2 ? values : [values[0] ?? 0, values[0] ?? 0];
  const n = safeValues.length;
  const stepX = w / (n - 1);
  const baseY = h - padBottom;
  const usableH = Math.max(1, h - padTop - padBottom);

  const points: SplinePoint[] = safeValues.map((raw, i) => {
    const norm = maxVal > 0 ? clamp(raw / maxVal, 0, 1) : 0;
    return {
      x: i * stepX,
      y: baseY - norm * usableH,
    };
  });

  let linePath = `M ${points[0].x.toFixed(2)} ${points[0].y.toFixed(2)}`;
  for (let i = 0; i < n - 1; i++) {
    const p0 = points[Math.max(0, i - 1)];
    const p1 = points[i];
    const p2 = points[i + 1];
    const p3 = points[Math.min(n - 1, i + 2)];

    const minY = Math.min(p1.y, p2.y);
    const maxY = Math.max(p1.y, p2.y);

    const cp1x = clamp(p1.x + (p2.x - p0.x) / 6, p1.x, p2.x);
    const cp1y = clamp(p1.y + (p2.y - p0.y) / 6, minY, maxY);
    const cp2x = clamp(p2.x - (p3.x - p1.x) / 6, p1.x, p2.x);
    const cp2y = clamp(p2.y - (p3.y - p1.y) / 6, minY, maxY);

    linePath += ` C ${cp1x.toFixed(2)} ${cp1y.toFixed(2)}, ${cp2x.toFixed(2)} ${cp2y.toFixed(2)}, ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`;
  }

  const areaPath = `${linePath} L ${w.toFixed(2)} ${h.toFixed(2)} L 0 ${h.toFixed(2)} Z`;
  return {
    linePath,
    areaPath,
    points,
    lastPoint: points[n - 1],
  };
}

const TOTAL_STROKE = "var(--mq-wave-total-stroke, var(--mq-accent, #9333EA))";
const TOTAL_FILL_A = "var(--mq-wave-total-fill-a, rgba(192, 132, 252, 0.42))";
const TOTAL_FILL_B = "var(--mq-wave-total-fill-b, rgba(243, 232, 255, 0.04))";
const TOTAL_GLOW = "var(--mq-accent-2, #C084FC)";

const PROXY_STROKE = "var(--mq-wave-proxy-stroke, #6B21A8)";
const PROXY_ACCENT = "var(--mq-wave-proxy-accent, var(--mq-accent-ink, #2E1065))";
const PROXY_FILL_A = "var(--mq-wave-proxy-fill-a, rgba(107, 33, 168, 0.36))";
const PROXY_FILL_B = "var(--mq-wave-proxy-fill-b, rgba(147, 51, 234, 0.04))";

export function TelemetryRibbon({
  connected,
  activeNodeName,
  tunActive,
  telemetry,
  history,
  onCloseConnections,
}: TelemetryRibbonProps) {
  const [waveView, setWaveView] = useState<"dual" | "overlay">("dual");
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const samples = useMemo<NormalizedSample[]>(() => {
    if (!history || history.length === 0) {
      return Array.from({ length: 28 }, () => normalizeSample());
    }
    if (history.length === 1) {
      const only = normalizeSample(history[0]);
      return [only, only];
    }
    return history.map((s) => normalizeSample(s));
  }, [history]);

  // Live & cumulative metrics (defensive fallbacks against missing fields)
  const upLive = connected ? Math.max(0, telemetry.upload_bps ?? 0) : 0;
  const downLive = connected ? Math.max(0, telemetry.download_bps ?? 0) : 0;
  const totalLiveBps = upLive + downLive;

  const proxyUpLive = connected ? Math.max(0, telemetry.proxy_upload_bps ?? 0) : 0;
  const proxyDownLive = connected ? Math.max(0, telemetry.proxy_download_bps ?? 0) : 0;
  const proxyLiveBps = proxyUpLive + proxyDownLive;

  const totalUploadCum = Math.max(0, telemetry.upload_total ?? 0);
  const totalDownloadCum = Math.max(0, telemetry.download_total ?? 0);
  const totalCumulative = totalUploadCum + totalDownloadCum;

  const proxyUploadCum = Math.max(0, telemetry.proxy_upload_total ?? 0);
  const proxyDownloadCum = Math.max(0, telemetry.proxy_download_total ?? 0);
  const proxyCumulative = proxyUploadCum + proxyDownloadCum;

  const activeConns = connected ? Math.max(0, telemetry.active_connections ?? 0) : 0;
  const proxyConns = connected
    ? clamp(Math.max(0, telemetry.proxy_active_connections ?? 0), 0, Math.max(activeConns, telemetry.proxy_active_connections ?? 0))
    : 0;
  const directConns = Math.max(0, activeConns - proxyConns);
  const connProxyPct = activeConns > 0 ? clamp(Math.round((proxyConns / activeConns) * 100), 0, 100) : 0;

  const liveProxyRatio =
    connected && totalLiveBps > 0
      ? clamp(Math.round((proxyLiveBps / totalLiveBps) * 100), 0, 100)
      : connected && totalCumulative > 0
      ? clamp(Math.round((proxyCumulative / totalCumulative) * 100), 0, 100)
      : 0;

  const q = clamp(Math.round(connected ? telemetry.dynamic_pressure_q ?? 0 : 0), 0, 100);
  const phase = pressurePhase(q, connected);

  // Waveform geometry
  const waveW = 560;
  const dualH = 68;
  const overlayH = 136;

  const {
    totalPeak,
    proxyPeak,
    sharedPeak,
    totalDualSpline,
    proxyDualSpline,
    totalOverlaySpline,
    proxyOverlaySpline,
  } = useMemo(() => {
    const tVals = samples.map((s) => s.totalBps);
    const pVals = samples.map((s) => s.proxyBps);
    const tPeak = Math.max(4096, ...tVals);
    const pPeak = Math.max(4096, ...pVals);
    const sPeak = Math.max(4096, tPeak, pPeak);

    return {
      totalPeak: tPeak,
      proxyPeak: pPeak,
      sharedPeak: sPeak,
      totalDualSpline: buildAerodynamicSpline(tVals, tPeak, waveW, dualH, 9, 5),
      proxyDualSpline: buildAerodynamicSpline(pVals, pPeak, waveW, dualH, 9, 5),
      totalOverlaySpline: buildAerodynamicSpline(tVals, sPeak, waveW, overlayH, 12, 6),
      proxyOverlaySpline: buildAerodynamicSpline(pVals, sPeak, waveW, overlayH, 12, 6),
    };
  }, [samples]);

  const handleWavePointerMove = (e: MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width <= 0 || samples.length < 2) return;
    const ratio = clamp((e.clientX - rect.left) / rect.width, 0, 1);
    setHoverIdx(Math.round(ratio * (samples.length - 1)));
  };

  const handleWavePointerLeave = () => {
    setHoverIdx(null);
  };

  const activeHoverIdx =
    hoverIdx !== null && hoverIdx >= 0 && hoverIdx < samples.length ? hoverIdx : null;
  const hoveredSample = activeHoverIdx !== null ? samples[activeHoverIdx] : null;
  const hoveredRatio =
    hoveredSample && hoveredSample.totalBps > 0
      ? clamp(Math.round((hoveredSample.proxyBps / hoveredSample.totalBps) * 100), 0, 100)
      : 0;
  const hoverPercentX =
    activeHoverIdx !== null ? (activeHoverIdx / Math.max(1, samples.length - 1)) * 100 : null;

  return (
    <section className="mq-panel mq-enter space-y-3.5 rounded-2xl p-4">
      {/* Row 1: Aerodynamic Flight Status Header */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <span className="relative flex h-2.5 w-2.5 shrink-0 items-center justify-center">
            {connected && (
              <span
                className="mq-pulse-ring absolute inline-flex h-full w-full rounded-full"
                style={{ backgroundColor: "var(--mq-ok)" }}
              />
            )}
            <span
              className="relative inline-flex h-2 w-2 rounded-full"
              style={{ backgroundColor: connected ? "var(--mq-ok)" : "var(--mq-ink-3)" }}
            />
          </span>

          <span
            className="max-w-[240px] truncate text-xs font-semibold tracking-tight sm:max-w-[340px]"
            style={{ color: "var(--mq-ink)" }}
            title={connected ? activeNodeName || "已连接" : "未连接 · 随时起飞"}
          >
            {connected ? activeNodeName || "已连接" : "未连接 · 随时起飞"}
          </span>

          <span
            className="rounded-full px-2 py-0.5 text-[11px] font-medium"
            style={{
              backgroundColor: connected ? "var(--mq-accent-soft)" : "var(--mq-subtle)",
              color: phase.color,
            }}
          >
            {phase.label}
          </span>

          {connected && (
            <span
              className="rounded-full px-2 py-0.5 text-[11px] font-medium"
              style={{
                backgroundColor: tunActive ? "var(--mq-ok-bg)" : "var(--mq-subtle)",
                color: tunActive ? "var(--mq-ok)" : "var(--mq-ink-2)",
              }}
            >
              {tunActive ? "TUN 虚拟网卡" : "系统代理"}
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          <span
            className="font-mono-tabular inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px]"
            style={{
              backgroundColor: "var(--mq-subtle)",
              color: "var(--mq-ink-3)",
              border: "1px solid var(--mq-border)",
            }}
          >
            <Timer className="h-3 w-3" style={{ color: "var(--mq-accent)" }} />
            {formatUptime(connected ? telemetry.uptime_secs : 0)}
          </span>

          {connected && (
            <button
              type="button"
              onClick={onCloseConnections}
              title="释放所有旧连接（切换规则或节点后常用）"
              className="mq-btn inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-medium hover:opacity-85"
              style={{
                backgroundColor: "var(--mq-accent-soft)",
                color: "var(--mq-accent-ink)",
                border: "1px solid var(--mq-border-strong)",
              }}
            >
              <Eraser className="h-3 w-3" />
              <span>释放连接</span>
            </button>
          )}
        </div>
      </div>

      {/* Row 2: Compact Aerodynamic KPI Strip */}
      <div className="grid grid-cols-2 gap-2.5 lg:grid-cols-4">
        {/* KPI 1: Total Traffic Rate */}
        <div className="mq-subtle rounded-xl px-3 py-2.5">
          <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--mq-ink-3)" }}>
            <span className="flex items-center gap-1.5 font-medium">
              <span
                className="inline-block h-2 w-2 rounded-full"
                style={{ backgroundColor: TOTAL_STROKE }}
              />
              总流量速率
            </span>
            <span className="font-mono-tabular text-[10px]">累计 {formatBytes(totalCumulative)}</span>
          </div>
          <div
            className="font-mono-tabular mt-1 text-sm font-bold tracking-tight"
            style={{ color: "var(--mq-ink)" }}
          >
            {formatRate(totalLiveBps)}
          </div>
          <div
            className="font-mono-tabular mt-0.5 flex flex-wrap items-center gap-2 text-[10px]"
            style={{ color: "var(--mq-ink-3)" }}
          >
            <span className="inline-flex items-center gap-0.5">
              <ArrowDown className="h-2.5 w-2.5" style={{ color: TOTAL_STROKE }} />
              {formatRate(downLive)}
            </span>
            <span className="inline-flex items-center gap-0.5">
              <ArrowUp className="h-2.5 w-2.5" style={{ color: TOTAL_GLOW }} />
              {formatRate(upLive)}
            </span>
          </div>
        </div>

        {/* KPI 2: Proxied Traffic Rate & Ratio */}
        <div className="mq-subtle rounded-xl px-3 py-2.5">
          <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--mq-ink-3)" }}>
            <span className="flex items-center gap-1.5 font-medium">
              <span
                className="inline-block h-2 w-2 rounded-full"
                style={{ backgroundColor: PROXY_STROKE }}
              />
              代理流量速率
            </span>
            <span
              className="font-mono-tabular rounded-full px-1.5 py-0.5 text-[10px] font-semibold"
              style={{
                backgroundColor: "var(--mq-accent-soft-2, var(--mq-accent-soft))",
                color: PROXY_ACCENT,
                border: "1px solid var(--mq-border-strong)",
              }}
              title="经代理节点转发流量占总流量比例"
            >
              占比 {liveProxyRatio}%
            </span>
          </div>
          <div
            className="font-mono-tabular mt-1 text-sm font-bold tracking-tight"
            style={{ color: "var(--mq-ink)" }}
          >
            {formatRate(proxyLiveBps)}
          </div>
          <div
            className="font-mono-tabular mt-0.5 flex flex-wrap items-center justify-between gap-1 text-[10px]"
            style={{ color: "var(--mq-ink-3)" }}
          >
            <span className="inline-flex items-center gap-1.5">
              <span>↓ {formatRate(proxyDownLive)}</span>
              <span>↑ {formatRate(proxyUpLive)}</span>
            </span>
            <span>累计 {formatBytes(proxyCumulative)}</span>
          </div>
        </div>

        {/* KPI 3: Active Connections (Proxy / Total) */}
        <div className="mq-subtle flex flex-col justify-between rounded-xl px-3 py-2.5">
          <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--mq-ink-3)" }}>
            <span className="flex items-center gap-1 font-medium">
              <Radio className="h-3 w-3" style={{ color: PROXY_STROKE }} /> 活跃连接
            </span>
            <span className="font-mono-tabular text-[10px]" style={{ color: "var(--mq-ink-2)" }}>
              代理 {proxyConns} / 总 {activeConns}
            </span>
          </div>
          <div className="mt-1 flex items-center gap-2">
            <span className="font-mono-tabular text-sm font-bold" style={{ color: "var(--mq-ink)" }}>
              {activeConns} 条
            </span>
            <div
              className="h-1.5 flex-1 overflow-hidden rounded-full"
              style={{ backgroundColor: "var(--mq-border)" }}
              title={`代理连接 ${proxyConns} 条 · 直连 ${directConns} 条`}
            >
              <div
                className="h-full rounded-full transition-all duration-300"
                style={{
                  width: `${activeConns > 0 ? Math.max(proxyConns > 0 ? 6 : 0, connProxyPct) : 0}%`,
                  backgroundColor: PROXY_STROKE,
                }}
              />
            </div>
          </div>
          <div className="font-mono-tabular mt-0.5 flex items-center justify-between text-[10px]" style={{ color: "var(--mq-ink-3)" }}>
            <span>直连 {directConns} 条</span>
            <span>Clash API</span>
          </div>
        </div>

        {/* KPI 4: Dynamic Pressure Max-Q */}
        <div className="mq-subtle flex flex-col justify-between rounded-xl px-3 py-2.5">
          <div className="flex items-center justify-between text-[11px]" style={{ color: "var(--mq-ink-3)" }}>
            <span className="flex items-center gap-1 font-medium">
              <Gauge className="h-3 w-3" style={{ color: TOTAL_STROKE }} /> 动压指数 Max-Q
            </span>
            <span className="font-mono-tabular text-[10px]" style={{ color: phase.color }}>
              {q >= 72 ? "PEAK" : q >= 35 ? "HIGH" : connected ? "NOMINAL" : "IDLE"}
            </span>
          </div>
          <div className="mt-1 flex items-center gap-2">
            <span className="font-mono-tabular text-sm font-bold" style={{ color: "var(--mq-ink)" }}>
              {q}%
            </span>
            <div
              className="h-1.5 flex-1 overflow-hidden rounded-full"
              style={{ backgroundColor: "var(--mq-border)" }}
            >
              <div
                className="h-full rounded-full transition-all duration-300"
                style={{
                  width: `${Math.max(connected ? 8 : 0, q)}%`,
                  background: `linear-gradient(90deg, ${TOTAL_STROKE}, ${TOTAL_GLOW})`,
                }}
              />
            </div>
          </div>
          <div className="font-mono-tabular mt-0.5 flex items-center justify-between text-[10px]" style={{ color: "var(--mq-ink-3)" }}>
            <span>窗口峰值 {formatRate(totalPeak)}</span>
            <span>{samples.length} 帧</span>
          </div>
        </div>
      </div>

      {/* Row 3: Dual "实时流量气动波形" Panel */}
      <div
        className="mq-subtle rounded-xl p-3"
        style={{
          backgroundColor: "var(--mq-subtle)",
        }}
      >
        {/* Waveform Header + View Toggle + Live Hover HUD */}
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className="inline-flex items-center gap-1.5 text-xs font-semibold tracking-tight"
              style={{ color: "var(--mq-ink)" }}
            >
              <Activity className="h-3.5 w-3.5" style={{ color: TOTAL_STROKE }} />
              实时流量气动波形
            </span>

            {hoveredSample ? (
              <div
                className="font-mono-tabular flex flex-wrap items-center gap-2 rounded-lg px-2 py-0.5 text-[11px]"
                style={{
                  backgroundColor: "var(--mq-card)",
                  border: "1px solid var(--mq-border-strong)",
                  color: "var(--mq-ink-2)",
                }}
              >
                <span style={{ color: "var(--mq-ink-3)" }}>
                  {activeHoverIdx === samples.length - 1
                    ? "最新"
                    : `-${Math.round((samples.length - 1 - (activeHoverIdx ?? 0)) * 1.8)}s`}
                </span>
                <span className="inline-flex items-center gap-1 font-semibold" style={{ color: TOTAL_STROKE }}>
                  总 {formatRate(hoveredSample.totalBps)}
                </span>
                <span className="inline-flex items-center gap-1 font-semibold" style={{ color: PROXY_STROKE }}>
                  代理 {formatRate(hoveredSample.proxyBps)}
                </span>
                <span style={{ color: "var(--mq-ink-3)" }}>({hoveredRatio}%)</span>
              </div>
            ) : (
              <div className="flex flex-wrap items-center gap-3 text-[11px]" style={{ color: "var(--mq-ink-3)" }}>
                <span className="inline-flex items-center gap-1.5">
                  <span
                    className="inline-block h-2 w-2 rounded-full"
                    style={{ backgroundColor: TOTAL_STROKE }}
                  />
                  总流量（上行+下行）
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span
                    className="inline-block h-2 w-2 rounded-full"
                    style={{ backgroundColor: PROXY_STROKE }}
                  />
                  代理流量（经节点转发）
                </span>
              </div>
            )}
          </div>

          {/* Dual-Track vs Overlay Segmented Pill */}
          <div
            className="flex items-center rounded-lg p-0.5 text-[11px]"
            style={{
              backgroundColor: "var(--mq-card)",
              border: "1px solid var(--mq-border)",
            }}
          >
            <button
              type="button"
              onClick={() => setWaveView("dual")}
              className="mq-btn inline-flex items-center gap-1 rounded-md px-2 py-0.5 font-medium"
              style={
                waveView === "dual"
                  ? {
                      backgroundColor: "var(--mq-accent-soft)",
                      color: "var(--mq-accent-ink)",
                    }
                  : { color: "var(--mq-ink-3)" }
              }
              title="上下双轨独立气动波形（互不遮挡）"
            >
              <Rows2 className="h-3 w-3" />
              <span>双轨对比</span>
            </button>
            <button
              type="button"
              onClick={() => setWaveView("overlay")}
              className="mq-btn inline-flex items-center gap-1 rounded-md px-2 py-0.5 font-medium"
              style={
                waveView === "overlay"
                  ? {
                      backgroundColor: "var(--mq-accent-soft)",
                      color: "var(--mq-accent-ink)",
                    }
                  : { color: "var(--mq-ink-3)" }
              }
              title="同纵轴叠加对比（直观查看代理占比）"
            >
              <Layers className="h-3 w-3" />
              <span>叠加视图</span>
            </button>
          </div>
        </div>

        {waveView === "dual" ? (
          /* ===================== DUAL-TRACK MODE (Default) ===================== */
          <div className="space-y-2.5">
            {/* TRACK 1: Total Traffic (Up + Down) */}
            <div
              className="rounded-xl px-3 py-2"
              style={{
                backgroundColor: "var(--mq-card)",
                border: "1px solid var(--mq-border)",
              }}
            >
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="inline-flex items-center gap-1.5 font-semibold" style={{ color: "var(--mq-ink)" }}>
                    <span
                      className="inline-block h-2 w-2 rounded-full"
                      style={{
                        backgroundColor: TOTAL_STROKE,
                        boxShadow: connected ? `0 0 8px ${TOTAL_STROKE}` : "none",
                      }}
                    />
                    总流量 · Total
                  </span>
                  <span className="font-mono-tabular text-[10px]" style={{ color: "var(--mq-ink-3)" }}>
                    ↓ {formatRate(hoveredSample ? hoveredSample.down : downLive)} · ↑{" "}
                    {formatRate(hoveredSample ? hoveredSample.up : upLive)}
                  </span>
                </div>
                <div className="font-mono-tabular flex flex-wrap items-center gap-2.5 text-[11px]">
                  <span className="font-bold" style={{ color: TOTAL_STROKE }}>
                    {formatRate(hoveredSample ? hoveredSample.totalBps : totalLiveBps)}
                  </span>
                  <span className="text-[10px]" style={{ color: "var(--mq-ink-3)" }}>
                    峰值 {formatRate(totalPeak)}
                  </span>
                  <span className="hidden text-[10px] sm:inline" style={{ color: "var(--mq-ink-3)" }}>
                    累计 {formatBytes(totalCumulative)}
                  </span>
                </div>
              </div>

              <div
                className="relative h-[68px] w-full cursor-crosshair select-none"
                onMouseMove={handleWavePointerMove}
                onMouseLeave={handleWavePointerLeave}
              >
                <svg
                  viewBox={`0 0 ${waveW} ${dualH}`}
                  className="h-full w-full overflow-visible"
                  preserveAspectRatio="none"
                >
                  <defs>
                    <linearGradient id="mq-grad-total-wave" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor={TOTAL_FILL_A} />
                      <stop offset="100%" stopColor={TOTAL_FILL_B} />
                    </linearGradient>
                  </defs>

                  {/* Subtle Aerodynamic Gridlines */}
                  <line
                    x1="0"
                    y1={dualH * 0.28}
                    x2={waveW}
                    y2={dualH * 0.28}
                    stroke="var(--mq-border)"
                    strokeWidth="0.75"
                    strokeDasharray="3 4"
                    vectorEffect="non-scaling-stroke"
                  />
                  <line
                    x1="0"
                    y1={dualH * 0.62}
                    x2={waveW}
                    y2={dualH * 0.62}
                    stroke="var(--mq-border)"
                    strokeWidth="0.75"
                    strokeDasharray="3 4"
                    vectorEffect="non-scaling-stroke"
                  />
                  <line
                    x1="0"
                    y1={dualH - 2}
                    x2={waveW}
                    y2={dualH - 2}
                    stroke="var(--mq-border)"
                    strokeWidth="1"
                    vectorEffect="non-scaling-stroke"
                  />

                  <path
                    d={totalDualSpline.areaPath}
                    fill="url(#mq-grad-total-wave)"
                    className="transition-all duration-300"
                  />
                  <path
                    d={totalDualSpline.linePath}
                    fill="none"
                    stroke={TOTAL_STROKE}
                    strokeWidth="2.2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    vectorEffect="non-scaling-stroke"
                    className="transition-all duration-300"
                  />
                </svg>

                {/* Synchronized Hover Hairline & Point */}
                {hoverPercentX !== null && activeHoverIdx !== null && (
                  <>
                    <div
                      className="pointer-events-none absolute top-0 bottom-0 w-px"
                      style={{
                        left: `${hoverPercentX}%`,
                        backgroundColor: "var(--mq-border-strong)",
                      }}
                    />
                    <span
                      className="pointer-events-none absolute h-2.5 w-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full border-2"
                      style={{
                        left: `${(totalDualSpline.points[activeHoverIdx].x / waveW) * 100}%`,
                        top: `${(totalDualSpline.points[activeHoverIdx].y / dualH) * 100}%`,
                        backgroundColor: TOTAL_STROKE,
                        borderColor: "var(--mq-card)",
                      }}
                    />
                  </>
                )}

                {/* Live Glowing Pulsing Tip Beacon */}
                <span
                  className="pointer-events-none absolute -translate-x-1/2 -translate-y-1/2"
                  style={{
                    left: `${(totalDualSpline.lastPoint.x / waveW) * 100}%`,
                    top: `${(totalDualSpline.lastPoint.y / dualH) * 100}%`,
                  }}
                >
                  {connected && (
                    <span
                      className="mq-wave-tip-pulse absolute -inset-1.5 rounded-full"
                      style={{ backgroundColor: TOTAL_GLOW, opacity: 0.55 }}
                    />
                  )}
                  <span
                    className="relative block h-2.5 w-2.5 rounded-full border-[1.5px]"
                    style={{
                      backgroundColor: TOTAL_STROKE,
                      borderColor: "var(--mq-card)",
                      boxShadow: connected ? `0 0 10px ${TOTAL_STROKE}` : "none",
                    }}
                  />
                </span>
              </div>
            </div>

            {/* TRACK 2: Proxied Traffic (Through Proxy Node) */}
            <div
              className="rounded-xl px-3 py-2"
              style={{
                backgroundColor: "var(--mq-card)",
                border: "1px solid var(--mq-border)",
              }}
            >
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="inline-flex items-center gap-1.5 font-semibold" style={{ color: "var(--mq-ink)" }}>
                    <span
                      className="inline-block h-2 w-2 rounded-full"
                      style={{
                        backgroundColor: PROXY_STROKE,
                        boxShadow: connected ? `0 0 8px ${PROXY_STROKE}` : "none",
                      }}
                    />
                    代理流量 · Proxied
                  </span>

                  <span
                    className="font-mono-tabular inline-flex items-center gap-1 rounded-full px-1.5 py-0.5 text-[10px] font-semibold"
                    style={{
                      backgroundColor: "var(--mq-accent-soft-2, var(--mq-accent-soft))",
                      color: PROXY_ACCENT,
                      border: "1px solid var(--mq-border-strong)",
                    }}
                  >
                    代理占比 {hoveredSample ? hoveredRatio : liveProxyRatio}%
                  </span>

                  <span
                    className="font-mono-tabular inline-flex items-center gap-1 rounded-full px-1.5 py-0.5 text-[10px]"
                    style={{
                      backgroundColor: "var(--mq-subtle)",
                      color: "var(--mq-ink-2)",
                      border: "1px solid var(--mq-border)",
                    }}
                    title="经代理节点的活跃连接数 / 总活跃连接数"
                  >
                    <Shield className="h-2.5 w-2.5" style={{ color: PROXY_STROKE }} />
                    {proxyConns}/{activeConns} 连接
                  </span>
                </div>

                <div className="font-mono-tabular flex flex-wrap items-center gap-2.5 text-[11px]">
                  <span className="font-bold" style={{ color: PROXY_STROKE }}>
                    {formatRate(hoveredSample ? hoveredSample.proxyBps : proxyLiveBps)}
                  </span>
                  <span className="text-[10px]" style={{ color: "var(--mq-ink-3)" }}>
                    峰值 {formatRate(proxyPeak)}
                  </span>
                  <span className="hidden text-[10px] sm:inline" style={{ color: "var(--mq-ink-3)" }}>
                    累计 {formatBytes(proxyCumulative)}
                  </span>
                </div>
              </div>

              <div
                className="relative h-[68px] w-full cursor-crosshair select-none"
                onMouseMove={handleWavePointerMove}
                onMouseLeave={handleWavePointerLeave}
              >
                <svg
                  viewBox={`0 0 ${waveW} ${dualH}`}
                  className="h-full w-full overflow-visible"
                  preserveAspectRatio="none"
                >
                  <defs>
                    <linearGradient id="mq-grad-proxy-wave" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor={PROXY_FILL_A} />
                      <stop offset="100%" stopColor={PROXY_FILL_B} />
                    </linearGradient>
                  </defs>

                  <line
                    x1="0"
                    y1={dualH * 0.28}
                    x2={waveW}
                    y2={dualH * 0.28}
                    stroke="var(--mq-border)"
                    strokeWidth="0.75"
                    strokeDasharray="3 4"
                    vectorEffect="non-scaling-stroke"
                  />
                  <line
                    x1="0"
                    y1={dualH * 0.62}
                    x2={waveW}
                    y2={dualH * 0.62}
                    stroke="var(--mq-border)"
                    strokeWidth="0.75"
                    strokeDasharray="3 4"
                    vectorEffect="non-scaling-stroke"
                  />
                  <line
                    x1="0"
                    y1={dualH - 2}
                    x2={waveW}
                    y2={dualH - 2}
                    stroke="var(--mq-border)"
                    strokeWidth="1"
                    vectorEffect="non-scaling-stroke"
                  />

                  <path
                    d={proxyDualSpline.areaPath}
                    fill="url(#mq-grad-proxy-wave)"
                    className="transition-all duration-300"
                  />
                  <path
                    d={proxyDualSpline.linePath}
                    fill="none"
                    stroke={PROXY_STROKE}
                    strokeWidth="2.2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    vectorEffect="non-scaling-stroke"
                    className="transition-all duration-300"
                  />
                </svg>

                {/* Synchronized Hover Hairline & Point */}
                {hoverPercentX !== null && activeHoverIdx !== null && (
                  <>
                    <div
                      className="pointer-events-none absolute top-0 bottom-0 w-px"
                      style={{
                        left: `${hoverPercentX}%`,
                        backgroundColor: "var(--mq-border-strong)",
                      }}
                    />
                    <span
                      className="pointer-events-none absolute h-2.5 w-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full border-2"
                      style={{
                        left: `${(proxyDualSpline.points[activeHoverIdx].x / waveW) * 100}%`,
                        top: `${(proxyDualSpline.points[activeHoverIdx].y / dualH) * 100}%`,
                        backgroundColor: PROXY_STROKE,
                        borderColor: "var(--mq-card)",
                      }}
                    />
                  </>
                )}

                {/* Live Glowing Pulsing Tip Beacon */}
                <span
                  className="pointer-events-none absolute -translate-x-1/2 -translate-y-1/2"
                  style={{
                    left: `${(proxyDualSpline.lastPoint.x / waveW) * 100}%`,
                    top: `${(proxyDualSpline.lastPoint.y / dualH) * 100}%`,
                  }}
                >
                  {connected && (
                    <span
                      className="mq-wave-tip-pulse absolute -inset-1.5 rounded-full"
                      style={{ backgroundColor: PROXY_STROKE, opacity: 0.55 }}
                    />
                  )}
                  <span
                    className="relative block h-2.5 w-2.5 rounded-full border-[1.5px]"
                    style={{
                      backgroundColor: PROXY_STROKE,
                      borderColor: "var(--mq-card)",
                      boxShadow: connected ? `0 0 10px ${PROXY_STROKE}` : "none",
                    }}
                  />
                </span>
              </div>
            </div>
          </div>
        ) : (
          /* ===================== OVERLAY MODE (Shared Y-Axis) ===================== */
          <div
            className="rounded-xl px-3 py-2.5"
            style={{
              backgroundColor: "var(--mq-card)",
              border: "1px solid var(--mq-border)",
            }}
          >
            <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px]">
              <div className="font-mono-tabular flex flex-wrap items-center gap-3">
                <span className="inline-flex items-center gap-1.5 font-semibold" style={{ color: TOTAL_STROKE }}>
                  <span className="inline-block h-2 w-2 rounded-full" style={{ backgroundColor: TOTAL_STROKE }} />
                  总流量 {formatRate(hoveredSample ? hoveredSample.totalBps : totalLiveBps)}
                </span>
                <span className="inline-flex items-center gap-1.5 font-semibold" style={{ color: PROXY_STROKE }}>
                  <span className="inline-block h-2 w-2 rounded-full" style={{ backgroundColor: PROXY_STROKE }} />
                  代理流量 {formatRate(hoveredSample ? hoveredSample.proxyBps : proxyLiveBps)}
                </span>
                <span
                  className="rounded-full px-1.5 py-0.5 text-[10px] font-semibold"
                  style={{
                    backgroundColor: "var(--mq-accent-soft-2, var(--mq-accent-soft))",
                    color: PROXY_ACCENT,
                    border: "1px solid var(--mq-border-strong)",
                  }}
                >
                  代理占比 {hoveredSample ? hoveredRatio : liveProxyRatio}%
                </span>
              </div>
              <span className="font-mono-tabular text-[10px]" style={{ color: "var(--mq-ink-3)" }}>
                同轴峰值 {formatRate(sharedPeak)} · 代理连接 {proxyConns}/{activeConns}
              </span>
            </div>

            <div
              className="relative h-[136px] w-full cursor-crosshair select-none"
              onMouseMove={handleWavePointerMove}
              onMouseLeave={handleWavePointerLeave}
            >
              {/* Subtle Y-Axis Reference Labels */}
              <span
                className="font-mono-tabular pointer-events-none absolute top-1 right-1 z-10 rounded px-1 text-[9px]"
                style={{
                  backgroundColor: "var(--mq-subtle)",
                  color: "var(--mq-ink-3)",
                }}
              >
                {formatRate(sharedPeak)}
              </span>
              <span
                className="font-mono-tabular pointer-events-none absolute top-1/2 right-1 z-10 -translate-y-1/2 rounded px-1 text-[9px]"
                style={{
                  backgroundColor: "var(--mq-subtle)",
                  color: "var(--mq-ink-3)",
                }}
              >
                {formatRate(sharedPeak / 2)}
              </span>

              <svg
                viewBox={`0 0 ${waveW} ${overlayH}`}
                className="h-full w-full overflow-visible"
                preserveAspectRatio="none"
              >
                <defs>
                  <linearGradient id="mq-grad-overlay-total-wave" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={TOTAL_FILL_A} />
                    <stop offset="100%" stopColor={TOTAL_FILL_B} />
                  </linearGradient>
                  <linearGradient id="mq-grad-overlay-proxy-wave" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={PROXY_FILL_A} />
                    <stop offset="100%" stopColor={PROXY_FILL_B} />
                  </linearGradient>
                </defs>

                {[0.25, 0.5, 0.75].map((ratio) => (
                  <line
                    key={ratio}
                    x1="0"
                    y1={overlayH * ratio}
                    x2={waveW}
                    y2={overlayH * ratio}
                    stroke="var(--mq-border)"
                    strokeWidth="0.75"
                    strokeDasharray="3 4"
                    vectorEffect="non-scaling-stroke"
                  />
                ))}
                <line
                  x1="0"
                  y1={overlayH - 2}
                  x2={waveW}
                  y2={overlayH - 2}
                  stroke="var(--mq-border)"
                  strokeWidth="1"
                  vectorEffect="non-scaling-stroke"
                />

                {/* Total Wave (Background Layer) */}
                <path
                  d={totalOverlaySpline.areaPath}
                  fill="url(#mq-grad-overlay-total-wave)"
                  className="transition-all duration-300"
                />
                <path
                  d={totalOverlaySpline.linePath}
                  fill="none"
                  stroke={TOTAL_STROKE}
                  strokeWidth="2.2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  vectorEffect="non-scaling-stroke"
                  className="transition-all duration-300"
                />

                {/* Proxied Wave (Foreground Layer) */}
                <path
                  d={proxyOverlaySpline.areaPath}
                  fill="url(#mq-grad-overlay-proxy-wave)"
                  className="transition-all duration-300"
                />
                <path
                  d={proxyOverlaySpline.linePath}
                  fill="none"
                  stroke={PROXY_STROKE}
                  strokeWidth="2.2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  vectorEffect="non-scaling-stroke"
                  className="transition-all duration-300"
                />
              </svg>

              {/* Hover Crosshair & Dual Points */}
              {hoverPercentX !== null && activeHoverIdx !== null && (
                <>
                  <div
                    className="pointer-events-none absolute top-0 bottom-0 w-px"
                    style={{
                      left: `${hoverPercentX}%`,
                      backgroundColor: "var(--mq-border-strong)",
                    }}
                  />
                  <span
                    className="pointer-events-none absolute h-2.5 w-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full border-2"
                    style={{
                      left: `${(totalOverlaySpline.points[activeHoverIdx].x / waveW) * 100}%`,
                      top: `${(totalOverlaySpline.points[activeHoverIdx].y / overlayH) * 100}%`,
                      backgroundColor: TOTAL_STROKE,
                      borderColor: "var(--mq-card)",
                    }}
                  />
                  <span
                    className="pointer-events-none absolute h-2.5 w-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full border-2"
                    style={{
                      left: `${(proxyOverlaySpline.points[activeHoverIdx].x / waveW) * 100}%`,
                      top: `${(proxyOverlaySpline.points[activeHoverIdx].y / overlayH) * 100}%`,
                      backgroundColor: PROXY_STROKE,
                      borderColor: "var(--mq-card)",
                    }}
                  />
                </>
              )}

              {/* Live Glowing Tip Beacons (Both Curves) */}
              <span
                className="pointer-events-none absolute -translate-x-1/2 -translate-y-1/2"
                style={{
                  left: `${(totalOverlaySpline.lastPoint.x / waveW) * 100}%`,
                  top: `${(totalOverlaySpline.lastPoint.y / overlayH) * 100}%`,
                }}
              >
                {connected && (
                  <span
                    className="mq-wave-tip-pulse absolute -inset-1.5 rounded-full"
                    style={{ backgroundColor: TOTAL_GLOW, opacity: 0.5 }}
                  />
                )}
                <span
                  className="relative block h-2.5 w-2.5 rounded-full border-[1.5px]"
                  style={{
                    backgroundColor: TOTAL_STROKE,
                    borderColor: "var(--mq-card)",
                    boxShadow: connected ? `0 0 10px ${TOTAL_STROKE}` : "none",
                  }}
                />
              </span>

              <span
                className="pointer-events-none absolute -translate-x-1/2 -translate-y-1/2"
                style={{
                  left: `${(proxyOverlaySpline.lastPoint.x / waveW) * 100}%`,
                  top: `${(proxyOverlaySpline.lastPoint.y / overlayH) * 100}%`,
                }}
              >
                {connected && (
                  <span
                    className="mq-wave-tip-pulse absolute -inset-1.5 rounded-full"
                    style={{ backgroundColor: PROXY_STROKE, opacity: 0.5 }}
                  />
                )}
                <span
                  className="relative block h-2.5 w-2.5 rounded-full border-[1.5px]"
                  style={{
                    backgroundColor: PROXY_STROKE,
                    borderColor: "var(--mq-card)",
                    boxShadow: connected ? `0 0 10px ${PROXY_STROKE}` : "none",
                  }}
                />
              </span>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
