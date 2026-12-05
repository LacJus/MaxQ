import { useEffect, useId, useState } from "react";

interface LaunchEasterEggProps {
  launchKey: number;
}

const STAGES = [
  "T+00:00 · IGNITION · JaxCore 引擎点火",
  "T+00:01 · PASSING MAX-Q · 突破最大动压!",
  "T+00:02 · ORBIT NOMINAL · SPKI 护盾全开",
];

const FIZZ_PARTICLES = [
  { cx: 14, cy: 13, r: 2.2, color: "#F3E8FF", delay: "0ms" },
  { cx: 6, cy: 27, r: 1.8, color: "#C084FC", delay: "120ms" },
  { cx: 20, cy: 33, r: 2.4, color: "#F3E8FF", delay: "240ms" },
  { cx: 2, cy: 18, r: 1.6, color: "#9333EA", delay: "320ms" },
  { cx: 24, cy: 9, r: 1.7, color: "#C084FC", delay: "180ms" },
];

/**
 * Playful non-blocking aerospace Easter egg triggered by clicking the MaxQ emblem 5 times
 * or pressing "模拟 Max-Q 升空" in the About / Lab tab.
 */
export function LaunchEasterEgg({ launchKey }: LaunchEasterEggProps) {
  const [visible, setVisible] = useState(false);
  const [stageIdx, setStageIdx] = useState(0);
  const uid = useId();
  const hullGradId = `${uid}-hull`;
  const plumeGradId = `${uid}-plume`;
  const finGradId = `${uid}-fin`;

  useEffect(() => {
    if (launchKey <= 0) return;
    setVisible(true);
    setStageIdx(0);
    const t1 = setTimeout(() => setStageIdx(1), 750);
    const t2 = setTimeout(() => setStageIdx(2), 1650);
    const t3 = setTimeout(() => setVisible(false), 2850);
    return () => {
      clearTimeout(t1);
      clearTimeout(t2);
      clearTimeout(t3);
    };
  }, [launchKey]);

  if (!visible) return null;

  return (
    <div className="pointer-events-none fixed inset-0 z-50 overflow-hidden">
      {/* Grape Soda 5-Stop Stage Telemetry Banner */}
      <div className="fixed left-1/2 top-5 -translate-x-1/2">
        <div
          className="mq-enter relative flex items-center gap-2.5 overflow-hidden rounded-full px-4 py-2 text-xs font-semibold"
          style={{
            background:
              "linear-gradient(135deg, #C084FC 0%, #9333EA 46%, #6B21A8 82%, #2E1065 100%)",
            border: "1px solid rgba(243, 232, 255, 0.55)",
            color: "#FFFFFF",
            boxShadow: "0 10px 28px -8px rgba(147, 51, 234, 0.52)",
          }}
        >
          {/* Effervescent fizz sparkles inside banner */}
          <span
            className="mq-fizz-spark absolute left-8 bottom-0 h-1.5 w-1.5 rounded-full"
            style={{ backgroundColor: "#F3E8FF", animationDelay: "0ms" }}
          />
          <span
            className="mq-fizz-spark absolute right-10 bottom-0 h-1 w-1 rounded-full"
            style={{ backgroundColor: "#C084FC", animationDelay: "650ms" }}
          />
          <span className="relative flex h-2.5 w-2.5 items-center justify-center">
            <span
              className="mq-pulse-ring absolute inline-flex h-full w-full rounded-full"
              style={{ backgroundColor: "#F3E8FF" }}
            />
            <span className="relative h-2 w-2 rounded-full bg-[#F3E8FF]" />
          </span>
          <span className="font-mono-tabular relative tracking-tight">{STAGES[stageIdx]}</span>
        </div>
      </div>

      {/* Geometric Grape Soda Rocket Flying Diagonally Across Viewport */}
      <div key={launchKey} className="mq-rocket-arc fixed left-0 top-1/2">
        <svg
          width="104"
          height="52"
          viewBox="0 0 104 52"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
        >
          <defs>
            <linearGradient id={hullGradId} x1="36" y1="12" x2="94" y2="40" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#F3E8FF" />
              <stop offset="28%" stopColor="#C084FC" />
              <stop offset="68%" stopColor="#9333EA" />
              <stop offset="100%" stopColor="#6B21A8" />
            </linearGradient>
            <linearGradient id={finGradId} x1="26" y1="8" x2="48" y2="44" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#9333EA" />
              <stop offset="60%" stopColor="#6B21A8" />
              <stop offset="100%" stopColor="#2E1065" />
            </linearGradient>
            <linearGradient id={plumeGradId} x1="4" y1="26" x2="36" y2="26" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#2E1065" stopOpacity="0" />
              <stop offset="30%" stopColor="#6B21A8" stopOpacity="0.6" />
              <stop offset="65%" stopColor="#C084FC" stopOpacity="0.92" />
              <stop offset="100%" stopColor="#F3E8FF" />
            </linearGradient>
          </defs>

          {/* Effervescent Grape Soda Burst Particles */}
          {FIZZ_PARTICLES.map((p, idx) => (
            <circle
              key={idx}
              cx={p.cx}
              cy={p.cy}
              r={p.r}
              fill={p.color}
              className="mq-fizz-spark"
              style={{ animationDelay: p.delay }}
            />
          ))}

          {/* Multi-layer Grape Soda Exhaust Plume */}
          <path d="M4 26L36 18V34L4 26Z" fill={`url(#${plumeGradId})`} />
          <path d="M16 26L36 21.2V30.8L16 26Z" fill="#C084FC" fillOpacity="0.9" />
          <path d="M24 26L36 23.2V28.8L24 26Z" fill="#F3E8FF" />

          {/* Thruster Nozzle Collar */}
          <rect x="33" y="20" width="4" height="12" rx="1.5" fill="#2E1065" />

          {/* Aerodynamic Fins */}
          <path d="M36 17L27 7H42L49 17H36Z" fill={`url(#${finGradId})`} />
          <path d="M36 35L27 45H42L49 35H36Z" fill={`url(#${finGradId})`} />

          {/* Rocket Hull */}
          <path
            d="M36 16H71C81 16 90 21.5 96 26C90 30.5 81 36 71 36H36V16Z"
            fill={`url(#${hullGradId})`}
          />
          {/* Crisp Lavender Mist Upper Highlight */}
          <path
            d="M40 18.5H70.5C77.5 18.5 84 21 89 24H40V18.5Z"
            fill="#F3E8FF"
            fillOpacity="0.38"
          />

          {/* Porthole Window */}
          <circle cx="66" cy="26" r="5.6" fill="#F3E8FF" />
          <circle cx="66" cy="26" r="3.4" fill="#6B21A8" />
          <circle cx="64.8" cy="24.8" r="1.2" fill="#F3E8FF" />
        </svg>
      </div>
    </div>
  );
}
