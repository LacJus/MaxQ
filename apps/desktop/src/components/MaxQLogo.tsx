import { useId } from "react";

interface MaxQLogoProps {
  size?: number;
  className?: string;
  interactive?: boolean;
  running?: boolean;
  onClick?: () => void;
  title?: string;
}

/**
 * Official MaxQ v1.5 vector brand mark:
 * Grape Soda 5-stop spectrum squircle (#F3E8FF rim sheen -> #C084FC -> #9333EA -> #6B21A8 -> #2E1065)
 * housing a crisp geometric white orbital `Q` whose tail launches upward-right
 * as an aerodynamic Max-Q delta arrow, accented with an orbital sparkle beacon.
 */
export function MaxQLogo({
  size = 38,
  className = "",
  interactive = false,
  running = false,
  onClick,
  title,
}: MaxQLogoProps) {
  const uid = useId();
  const bodyGradId = `${uid}-body`;
  const rimGradId = `${uid}-rim`;
  const sheenGradId = `${uid}-sheen`;

  return (
    <button
      type="button"
      onClick={onClick}
      title={title}
      disabled={!onClick}
      className={`group relative inline-flex shrink-0 items-center justify-center rounded-2xl focus:outline-none ${
        interactive
          ? "cursor-pointer transition-transform duration-200 hover:scale-105 active:scale-95"
          : "cursor-default"
      } ${className}`}
      style={{
        width: size,
        height: size,
        boxShadow: running ? "0 0 0 2px var(--mq-glow), 0 6px 18px -6px var(--mq-glow)" : undefined,
      }}
    >
      <svg
        width={size}
        height={size}
        viewBox="0 0 100 100"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-label="MaxQ Logo"
        className={interactive ? "transition-filter duration-200 group-hover:drop-shadow-[0_4px_12px_rgba(147,51,234,0.42)]" : ""}
      >
        <defs>
          {/* Grape Soda 4-stop rich squircle body */}
          <linearGradient id={bodyGradId} x1="6" y1="4" x2="94" y2="96" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#C084FC" />
            <stop offset="38%" stopColor="#9333EA" />
            <stop offset="74%" stopColor="#6B21A8" />
            <stop offset="100%" stopColor="#2E1065" />
          </linearGradient>
          {/* Luminous #F3E8FF rim sheen */}
          <linearGradient id={rimGradId} x1="8" y1="6" x2="90" y2="92" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#F3E8FF" stopOpacity="0.92" />
            <stop offset="38%" stopColor="#C084FC" stopOpacity="0.45" />
            <stop offset="100%" stopColor="#2E1065" stopOpacity="0.2" />
          </linearGradient>
          {/* Subtle airy top-left lavender mist glow */}
          <radialGradient id={sheenGradId} cx="0" cy="0" r="1" gradientUnits="userSpaceOnUse" gradientTransform="translate(24 18) rotate(45) scale(52)">
            <stop offset="0%" stopColor="#F3E8FF" stopOpacity="0.42" />
            <stop offset="55%" stopColor="#C084FC" stopOpacity="0.08" />
            <stop offset="100%" stopColor="#9333EA" stopOpacity="0" />
          </radialGradient>
        </defs>

        {/* Rounded Grape Soda squircle with crisp #F3E8FF rim sheen */}
        <rect x="2" y="2" width="96" height="96" rx="24" fill={`url(#${bodyGradId})`} />
        <rect x="2" y="2" width="96" height="96" rx="24" fill={`url(#${sheenGradId})`} />
        <rect
          x="3.2"
          y="3.2"
          width="93.6"
          height="93.6"
          rx="22.8"
          stroke={`url(#${rimGradId})`}
          strokeWidth="2.2"
        />

        {/* Subtle kinetic orbital ring & sparkle beacon */}
        <g className={running ? "mq-orbit-slow" : interactive ? "origin-center transition-transform duration-500 group-hover:rotate-12" : ""}>
          <circle
            cx="47.5"
            cy="48.5"
            r="34"
            stroke="#F3E8FF"
            strokeOpacity={running ? "0.42" : "0.2"}
            strokeWidth="1.2"
            strokeDasharray="3 5"
          />
          <circle cx="21.5" cy="26.5" r="3.2" fill="#F3E8FF" fillOpacity="0.95" />
          <circle cx="21.5" cy="26.5" r="6" fill="#C084FC" fillOpacity="0.32" />
        </g>

        {/* Orbital Q ring with clean aerodynamic gap at upper-right & lower-right */}
        <path
          d="M61.5 29.8C57.6 26.8 52.8 25 47.5 25C34.5 25 24 35.5 24 48.5C24 61.5 34.5 72 47.5 72C51.6 72 55.4 71 58.8 69.2"
          stroke="#FFFFFF"
          strokeWidth="8.6"
          strokeLinecap="butt"
        />
        <path
          d="M67.2 38.2C69.6 41.3 71 44.8 71 48.5C71 54.4 68.8 59.8 65.2 63.9"
          stroke="#FFFFFF"
          strokeWidth="8.6"
          strokeLinecap="butt"
        />

        {/* Aerodynamic upward delta tail (lifts slightly on hover) */}
        <g
          className={
            interactive
              ? "transition-transform duration-200 group-hover:translate-x-[1.8px] group-hover:-translate-y-[1.8px]"
              : ""
          }
        >
          <path
            d="M36.5 55.2L67.6 28.4L62.8 23.6L79.5 20.5L75.4 36.8L70.6 32.1L56.2 49.4C54.3 51.7 54.5 55.1 56.6 57.2L74.8 75.5H63.5L49.2 61.2C45.8 57.8 41.2 55.5 36.5 55.2Z"
            fill="#FFFFFF"
          />
          {/* Crisp #F3E8FF specular accent dot at delta apex */}
          <circle cx="77.2" cy="22.8" r="2.2" fill="#F3E8FF" />
        </g>
      </svg>
    </button>
  );
}
