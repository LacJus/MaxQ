import { useState } from "react";
import {
  Check,
  Copy,
  Cpu,
  Fingerprint,
  Heart,
  Layers,
  Lock,
  Palette,
  Rocket,
  ShieldCheck,
  Sparkles,
  Volume2,
  VolumeX,
} from "lucide-react";
import type { AboutInfo } from "../types";
import { MaxQLogo } from "./MaxQLogo";
import { SpkiSigil } from "./SpkiSigil";

interface AboutViewProps {
  about: AboutInfo;
  soundEnabled: boolean;
  onToggleSound: () => void;
  onTriggerLaunch: () => void;
  onCopyDiagnostics: () => Promise<void>;
}

const GRAPE_SODA_SWATCHES = [
  { stop: "0% FROM", hex: "#F3E8FF", name: "Lavender Mist", ink: "#2E1065" },
  { stop: "25%", hex: "#C084FC", name: "Violet Glow", ink: "#2E1065" },
  { stop: "50% VIA", hex: "#9333EA", name: "Grape Soda", ink: "#FFFFFF" },
  { stop: "75%", hex: "#6B21A8", name: "Royal Plum", ink: "#F3E8FF" },
  { stop: "100% TO", hex: "#2E1065", name: "Cosmic Aubergine", ink: "#F3E8FF" },
] as const;

export function AboutView({
  about,
  soundEnabled,
  onToggleSound,
  onTriggerLaunch,
  onCopyDiagnostics,
}: AboutViewProps) {
  const [sigilInput, setSigilInput] = useState("MaxQ-JaxCore-JucStudio-Neon");
  const [copied, setCopied] = useState(false);
  const [copiedSwatch, setCopiedSwatch] = useState<string | null>(null);

  const handleCopy = async () => {
    await onCopyDiagnostics();
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleCopySwatch = async (hex: string) => {
    try {
      await navigator.clipboard.writeText(hex);
    } catch {
      // Ignore clipboard permission errors in restricted contexts
    }
    setCopiedSwatch(hex);
    setTimeout(() => setCopiedSwatch((prev) => (prev === hex ? null : prev)), 1500);
  };

  return (
    <div className="mq-enter mx-auto max-w-5xl space-y-5">
      {/* Brand Hero Showcase Card — Grape Soda Aurora Banner */}
      <section className="mq-aurora-banner rounded-2xl p-6 sm:p-8">
        {/* Decorative Effervescent Grape Soda Fizz Sparks */}
        <span
          className="mq-fizz-spark absolute right-14 top-10 h-2 w-2 rounded-full"
          style={{ backgroundColor: "#C084FC", animationDelay: "0ms" }}
        />
        <span
          className="mq-fizz-spark absolute right-28 top-16 h-1.5 w-1.5 rounded-full"
          style={{ backgroundColor: "#9333EA", animationDelay: "900ms" }}
        />
        <span
          className="mq-fizz-spark absolute right-8 top-24 h-2.5 w-2.5 rounded-full"
          style={{ backgroundColor: "#F3E8FF", animationDelay: "1700ms" }}
        />
        <div
          className="pointer-events-none absolute -right-14 -top-14 h-56 w-56 rounded-full opacity-30"
          style={{
            background: "radial-gradient(circle, var(--mq-accent-vivid) 0%, transparent 70%)",
          }}
        />

        <div className="relative flex flex-col items-start justify-between gap-6 sm:flex-row sm:items-center">
          <div className="flex items-center gap-5">
            <div className="mq-float">
              <MaxQLogo
                size={76}
                interactive
                onClick={onTriggerLaunch}
                title="点击触发 Max-Q 升空彩蛋！"
              />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="text-2xl font-bold tracking-tight" style={{ color: "var(--mq-ink)" }}>
                  MaxQ
                </h1>
                <span
                  className="font-mono-tabular rounded-full px-2.5 py-0.5 text-xs font-semibold"
                  style={{
                    backgroundColor: "var(--mq-accent-soft)",
                    color: "var(--mq-accent-ink)",
                    border: "1px solid var(--mq-border-strong)",
                  }}
                >
                  v{about.app_version}
                </span>
                <span
                  className="rounded-full px-2.5 py-0.5 text-[11px] font-medium"
                  style={{
                    backgroundColor: "var(--mq-ok-bg)",
                    color: "var(--mq-ok)",
                  }}
                >
                  Scheme A 安全默认
                </span>
              </div>
              <p className="mt-1.5 text-sm font-medium" style={{ color: "var(--mq-ink-2)" }}>
                跨越最大动压 · 轻量、扁平、高安全性的新一代现代直连代理桌面客户端
              </p>
              <p className="mt-1 text-xs" style={{ color: "var(--mq-ink-3)" }}>
                名称源自航天动力学中的 <strong style={{ color: "var(--mq-ink-2)" }}>Max-Q（最大动压点）</strong>
                ——突破复杂网络阻力、进入平滑高速轨道的瞬间。
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={onTriggerLaunch}
              className="mq-btn mq-btn-primary flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold"
            >
              <Rocket className="h-3.5 w-3.5" /> 模拟 Max-Q 升空
            </button>
            <button
              onClick={handleCopy}
              className="mq-btn mq-subtle flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium"
              style={{ color: "var(--mq-ink)" }}
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5" style={{ color: "var(--mq-ok)" }} /> 已复制脱敏诊断
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" style={{ color: "var(--mq-accent)" }} /> 复制脱敏诊断
                </>
              )}
            </button>
          </div>
        </div>

        {/* Grape Soda v1.5 Brand Identity Palette Swatch Strip */}
        <div
          className="relative mt-6 rounded-xl border p-4"
          style={{
            backgroundColor: "var(--mq-card)",
            borderColor: "var(--mq-border)",
          }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Palette className="h-3.5 w-3.5" style={{ color: "var(--mq-accent)" }} />
              <span className="text-xs font-semibold" style={{ color: "var(--mq-ink)" }}>
                Grape Soda v1.5 品牌色阶 · 葡萄汽水五段光谱
              </span>
            </div>
            <span className="font-mono-tabular text-[11px]" style={{ color: "var(--mq-ink-3)" }}>
              点击色块即可复制 HEX 色值
            </span>
          </div>

          {/* Continuous 5-Stop Spectrum Bar */}
          <div
            className="mt-2.5 h-2 w-full rounded-full"
            style={{
              background:
                "linear-gradient(90deg, #F3E8FF 0%, #C084FC 25%, #9333EA 50%, #6B21A8 75%, #2E1065 100%)",
            }}
          />

          {/* Interactive 5-Stop Swatch Cards */}
          <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-5">
            {GRAPE_SODA_SWATCHES.map((swatch) => {
              const isCopied = copiedSwatch === swatch.hex;
              return (
                <button
                  key={swatch.hex}
                  type="button"
                  onClick={() => handleCopySwatch(swatch.hex)}
                  title={`复制 ${swatch.hex} (${swatch.name})`}
                  className="mq-btn group flex flex-col items-start rounded-xl border p-2 text-left"
                  style={{
                    backgroundColor: "var(--mq-subtle)",
                    borderColor: isCopied ? "var(--mq-accent)" : "var(--mq-border)",
                  }}
                >
                  <div
                    className="flex h-8 w-full items-center justify-between rounded-lg px-2 text-[10px] font-semibold"
                    style={{
                      backgroundColor: swatch.hex,
                      color: swatch.ink,
                      border: swatch.hex === "#F3E8FF" ? "1px solid rgba(147,51,234,0.22)" : undefined,
                    }}
                  >
                    <span className="font-mono-tabular">{swatch.stop}</span>
                    {isCopied ? (
                      <Check className="h-3 w-3" />
                    ) : (
                      <Copy className="h-2.5 w-2.5 opacity-0 transition-opacity group-hover:opacity-80" />
                    )}
                  </div>
                  <div className="font-mono-tabular mt-1.5 text-[11px] font-bold" style={{ color: "var(--mq-ink)" }}>
                    {isCopied ? "已复制" : swatch.hex}
                  </div>
                  <div className="truncate text-[10px]" style={{ color: "var(--mq-ink-3)" }}>
                    {swatch.name}
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Core Attribution Banner (Required Credits: JaxCore · sing-box & JucStudio · Neon) */}
        <div className="relative mt-4 grid gap-3 sm:grid-cols-2">
          <div
            className="flex items-center gap-3.5 rounded-xl border p-4"
            style={{
              backgroundColor: "var(--mq-accent-soft)",
              borderColor: "var(--mq-border-strong)",
            }}
          >
            <div
              className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl"
              style={{ backgroundColor: "var(--mq-card)", color: "var(--mq-accent)" }}
            >
              <Cpu className="h-5 w-5" />
            </div>
            <div>
              <div className="text-[11px] font-medium uppercase tracking-wider" style={{ color: "var(--mq-accent-ink)" }}>
                Core Runtime Attribution
              </div>
              <div className="mt-0.5 text-sm font-bold" style={{ color: "var(--mq-ink)" }}>
                Powered by JaxCore · sing-box 内核
              </div>
              <div className="font-mono-tabular mt-0.5 text-xs" style={{ color: "var(--mq-ink-2)" }}>
                sing-box v{about.core_version} · 原生 TUN + 全协议直连内核
              </div>
            </div>
          </div>

          <div
            className="flex items-center gap-3.5 rounded-xl border p-4"
            style={{
              backgroundColor: "var(--mq-accent-soft-2)",
              borderColor: "var(--mq-border-strong)",
            }}
          >
            <div
              className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl"
              style={{ backgroundColor: "var(--mq-card)", color: "var(--mq-accent-vivid)" }}
            >
              <Sparkles className="h-5 w-5" />
            </div>
            <div>
              <div className="text-[11px] font-medium uppercase tracking-wider" style={{ color: "var(--mq-accent-ink)" }}>
                Created & Crafted By
              </div>
              <div className="mt-0.5 text-sm font-bold" style={{ color: "var(--mq-ink)" }}>
                制作者：{about.creator}
              </div>
              <div className="mt-0.5 flex items-center gap-1 text-xs" style={{ color: "var(--mq-ink-2)" }}>
                <span>Grape Soda 灵动视觉设计 · Rust + Tauri v2 全栈架构</span>
                <Heart className="h-3 w-3" style={{ color: "var(--mq-accent)" }} />
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Real-Time Rust Environment & Architecture Cards */}
      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {[
          {
            icon: Layers,
            label: "运行环境",
            val: `${about.os.toUpperCase()} / ${about.arch}`,
            sub: `服务协议 v${about.service_protocol_version}`,
          },
          {
            icon: ShieldCheck,
            label: "本地信任库",
            val: `${about.pinned_spki_nodes} / ${about.total_nodes} 节点`,
            sub: `共 ${about.total_profiles} 套配置已隔离存储`,
          },
          {
            icon: Lock,
            label: "内置分流规则",
            val: `${about.builtin_rule_count.toLocaleString()} 条`,
            sub: "国内直连 + CN IP-CIDR（彻底脱敏）",
          },
          {
            icon: Fingerprint,
            label: "证书探测引擎",
            val: "Rustls + Quinn",
            sub: "绕过 Schannel · 支持 Hy2 Salamander",
          },
        ].map((card) => {
          const Icon = card.icon;
          return (
            <div key={card.label} className="mq-panel mq-stagger-in rounded-2xl p-4">
              <div className="flex items-center gap-2 text-xs" style={{ color: "var(--mq-ink-3)" }}>
                <Icon className="h-3.5 w-3.5" style={{ color: "var(--mq-accent)" }} />
                {card.label}
              </div>
              <div className="font-mono-tabular mt-2 text-base font-bold" style={{ color: "var(--mq-ink)" }}>
                {card.val}
              </div>
              <div className="mt-0.5 text-[11px]" style={{ color: "var(--mq-ink-2)" }}>
                {card.sub}
              </div>
            </div>
          );
        })}
      </section>

      {/* Interactive Fun Lab (SPKI Visual Crest Playground + Chime Toggle + Tech Stack) */}
      <section className="grid gap-5 lg:grid-cols-12">
        <div className="mq-panel rounded-2xl p-5 lg:col-span-7">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold" style={{ color: "var(--mq-ink)" }}>
                SPKI 视觉徽章实验场（Fun + Security）
              </h2>
              <p className="mt-1 text-xs" style={{ color: "var(--mq-ink-2)" }}>
                MaxQ 会把每个节点的真实 SPKI SHA-256 指纹实时映射为独一无二的 5×5 几何图腾——证书一旦被中间人替换，图腾立刻剧变。
              </p>
            </div>
          </div>

          <div className="mt-4 flex flex-col items-start gap-4 sm:flex-row sm:items-center">
            <SpkiSigil seed={sigilInput || "MaxQ"} size={72} />
            <div className="w-full flex-1 space-y-2">
              <input
                value={sigilInput}
                onChange={(e) => setSigilInput(e.target.value)}
                placeholder="输入任意指纹或文字，实时观察图腾变化..."
                className="font-mono-tabular mq-subtle w-full rounded-xl px-3.5 py-2 text-xs focus:outline-none"
                style={{ color: "var(--mq-ink)" }}
              />
              <div className="flex flex-wrap gap-1.5">
                {["MaxQ-JaxCore-JucStudio-Neon", "SPKI-Pinned-Tokyo-Edge", "MITM-Alert-Changed!"].map(
                  (preset) => (
                    <button
                      key={preset}
                      onClick={() => setSigilInput(preset)}
                      className="mq-btn rounded-lg px-2.5 py-1 text-[11px] font-medium"
                      style={{
                        backgroundColor: "var(--mq-accent-soft)",
                        color: "var(--mq-accent-ink)",
                      }}
                    >
                      {preset}
                    </button>
                  )
                )}
              </div>
            </div>
          </div>
        </div>

        <div className="mq-panel flex flex-col justify-between rounded-2xl p-5 lg:col-span-5">
          <div>
            <h2 className="text-sm font-semibold" style={{ color: "var(--mq-ink)" }}>
              灵动实验室 & 开源致谢
            </h2>
            <p className="mt-1 text-xs" style={{ color: "var(--mq-ink-2)" }}>
              可选开启 Web Audio 轻音效（无外链资源，连接/升空时奏响轻盈和弦），随时可关。
            </p>

            <div className="mq-subtle mt-3.5 flex items-center justify-between rounded-xl px-3.5 py-2.5">
              <div className="flex items-center gap-2 text-xs font-medium" style={{ color: "var(--mq-ink)" }}>
                {soundEnabled ? (
                  <Volume2 className="h-4 w-4" style={{ color: "var(--mq-accent)" }} />
                ) : (
                  <VolumeX className="h-4 w-4" style={{ color: "var(--mq-ink-3)" }} />
                )}
                灵动微音效（连接 / 升空和弦）
              </div>
              <button
                onClick={onToggleSound}
                className="mq-btn rounded-full px-3 py-1 text-[11px] font-semibold"
                style={{
                  backgroundColor: soundEnabled ? "var(--mq-accent)" : "var(--mq-border)",
                  color: soundEnabled ? "#ffffff" : "var(--mq-ink-2)",
                }}
              >
                {soundEnabled ? "已开启" : "已静音"}
              </button>
            </div>
          </div>

          <div className="mt-4 flex flex-wrap gap-1.5 text-[11px]">
            {[
              "JaxCore · sing-box",
              "JucStudio · Neon",
              "Grape Soda v1.5",
              "Tauri v2",
              "Rust",
              "React 19",
              "rustls / quinn",
              "WinTun",
              "SQLite WAL",
            ].map((tech) => (
              <span
                key={tech}
                className="rounded-lg px-2 py-1 font-medium"
                style={{ backgroundColor: "var(--mq-subtle)", color: "var(--mq-ink-2)" }}
              >
                {tech}
              </span>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
