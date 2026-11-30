import { useEffect, useRef, useState } from "react";
import "./PlatformTokenCosts.css";

const TOKEN_COST_ROWS = [
  {
    id: "claude-sonnet",
    platform: "Claude Code",
    model: "(Sonnet 4.6, API)",
    cost: "$1,875",
    detail:
      "Subscriptions cap usage, but heavy agent work reaches the limit quickly.",
    logo: "/images/platforms/claude-code.svg",
  },
  {
    id: "claude-opus",
    platform: "Claude Code",
    model: "(Opus 4.8, API)",
    cost: "$3,125",
    logo: "/images/platforms/claude-code.svg",
  },
  {
    id: "cursor",
    platform: "Cursor",
    model: "(GPT-5.4, API)",
    cost: "$2,125",
    detail:
      "Usage beyond plan credits is estimated at the selected model's API rate.",
    logo: "/images/platforms/cursor.svg",
    logoStyle: "cursor",
  },
  {
    id: "github-copilot",
    platform: "GitHub Copilot",
    model: "(Gemini 3.1 Pro, AI Credits)",
    cost: "$1,565",
    logo: "/images/platforms/github-copilot.svg",
  },
  {
    id: "google-antigravity",
    platform: "Google Antigravity",
    model: "(AI credits)",
    cost: "An estimated $469, based on $25 per 2,500 credits and a Flash-level output price",
    logo: "/images/platforms/gemini-cli.svg",
  },
  {
    id: "openclaw-haiku",
    platform: "OpenClaw",
    model: "(Claude Haiku 4.5, API)",
    cost: "$625",
    logo: "/images/platforms/openclaw.svg",
  },
  {
    id: "openclaw-hermes",
    platform: "OpenClaw",
    model: "(Hermes 4 70B, OpenRouter)",
    cost: "$50",
    logo: "/images/platforms/openclaw.svg",
  },
  {
    id: "hermes-kimi",
    platform: "Hermes Agent",
    model: "(Kimi K2.5, API)",
    cost: "$750",
    logo: "/images/platforms/hermes-agent.svg",
    logoStyle: "hermes",
  },
  {
    id: "hermes-405b",
    platform: "Hermes Agent",
    model: "(Hermes 3 405B, OpenRouter)",
    cost: "$375",
    logo: "/images/platforms/hermes-agent.svg",
    logoStyle: "hermes",
  },
  {
    id: "goose-gpt",
    platform: "Goose",
    model: "(GPT-5.2, API)",
    cost: "$875",
    logo: "/images/platforms/goose.svg",
    logoStyle: "goose",
  },
  {
    id: "goose-qwen",
    platform: "Goose",
    model: "(Qwen3 Coder 480B, OpenRouter)",
    cost: "$100",
    logo: "/images/platforms/goose.svg",
    logoStyle: "goose",
  },
];

function TypedCostCopy({ row, index }) {
  const fullText = `${row.platform} ${row.model} ${row.cost}.${row.detail ? ` ${row.detail}` : ""}`;
  const [typedLength, setTypedLength] = useState(fullText.length);

  useEffect(() => {
    const prefersReducedMotion =
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

    if (prefersReducedMotion) {
      setTypedLength(fullText.length);
      return undefined;
    }

    let typeTimer;
    let holdTimer;

    const beginTyping = () => {
      setTypedLength(0);
      typeTimer = window.setInterval(() => {
        setTypedLength((current) => {
          if (current >= fullText.length) {
            window.clearInterval(typeTimer);
            holdTimer = window.setTimeout(beginTyping, 10000);
            return current;
          }
          return Math.min(current + 2, fullText.length);
        });
      }, 38);
    };

    const startTimer = window.setTimeout(beginTyping, index * 180);

    return () => {
      window.clearTimeout(startTimer);
      window.clearTimeout(holdTimer);
      window.clearInterval(typeTimer);
    };
  }, [fullText, index]);

  return (
    <p className="platform-token-cost-copy">
      <span className="sr-only">{fullText}</span>
      <span aria-hidden="true">
        {fullText.slice(0, typedLength)}
        {typedLength < fullText.length ? (
          <span className="platform-token-cost-caret" />
        ) : null}
      </span>
    </p>
  );
}

function PlatformCostLogo({ row }) {
  if (row.logoStyle) {
    return (
      <span
        className={`platform-token-cost-logo platform-token-cost-logo-${row.logoStyle}`}
        style={{ "--logo-url": `url(${row.logo})` }}
        aria-hidden="true"
      />
    );
  }

  return (
    <img
      className="platform-token-cost-logo"
      src={row.logo}
      alt=""
      draggable="false"
    />
  );
}

export default function PlatformTokenCosts() {
  const [started, setStarted] = useState(false);
  const sectionRef = useRef(null);

  useEffect(() => {
    const node = sectionRef.current;
    if (!node) return undefined;

    if (typeof IntersectionObserver === "undefined") {
      setStarted(true);
      return undefined;
    }

    const observer = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) {
          setStarted(true);
          observer.disconnect();
        }
      },
      { threshold: 0.15 },
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, []);

  return (
    <section
      ref={sectionRef}
      className={`platform-token-costs ${started ? "is-visible" : ""}`}
      aria-labelledby="platform-token-costs-title"
      data-testid="platform-token-costs"
    >
      <div className="platform-token-costs-inner">
        <div className="platform-token-costs-heading">
          <span className="platform-token-costs-kicker">
            Output token estimate
          </span>
          <h2
            id="platform-token-costs-title"
            className="platform-token-costs-title"
          >
            What 125 Million Output Tokens Cost on Each Platform
          </h2>
          <p className="platform-token-costs-subtitle">
            Protected with the starter package for $20
          </p>
        </div>

        <div className="platform-token-costs-list">
          {TOKEN_COST_ROWS.map((row, index) => (
            <div
              key={row.id}
              className="platform-token-cost-row"
              style={{ "--cost-row-delay": `${index * 90}ms` }}
              data-testid={`platform-token-cost-${row.id}`}
            >
              <span className="platform-token-cost-beam" aria-hidden="true" />
              <PlatformCostLogo row={row} />
              <TypedCostCopy row={row} index={index} />
            </div>
          ))}
        </div>

        <p className="platform-token-costs-summary">
          Open-source agents are free to install, but the model they run on is
          not. Every token they send is billed by the model provider, so the
          total cost depends mainly on which model you choose.
        </p>
      </div>
    </section>
  );
}
