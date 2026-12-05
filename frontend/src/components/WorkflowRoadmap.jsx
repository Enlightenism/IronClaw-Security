import { useEffect, useState } from "react";
import "./WorkflowRoadmap.css";

const STAGES = [
  {
    short: "Agent",
    title: "Agent activity",
    copy: "A task, prompt, tool call, file, command, or agent return is treated as untrusted.",
  },
  {
    short: "Intercept",
    title: "IronClaw-Security intercepts",
    copy: "Every agent output is stopped before it reaches the user workflow or platform.",
  },
  {
    short: "Normalize",
    title: "Artifact normalized",
    copy: "The return is converted into a locked artifact for consistent Python and policy review.",
  },
  {
    short: "Sandbox",
    title: "Fresh sandbox isolation",
    copy: "The artifact enters a fresh read-only, no-network sandbox separate from the user's machine.",
  },
  {
    short: "Python",
    title: "Python security library",
    copy: "Deterministic rules scan for prompt injection, secrets, malware indicators, unsafe files, commands, and network content.",
  },
  {
    short: "AI Brain",
    title: "AI brain and policy",
    copy: "The IronClaw-Security AI brain correlates findings and applies policy, allow-lists, deny-lists, and fail-closed verdict rules.",
  },
  {
    short: "Verdict",
    title: "Final sandbox verdict",
    copy: "Only a complete allow verdict can proceed. Suspicious, malformed, unavailable, or incomplete scans remain blocked.",
  },
  {
    short: "Release",
    title: "Release or block",
    copy: "Clean output is released to the user. Threatening output stays isolated and is replaced or withheld.",
  },
];

const SECURITY_LAYERS = [
  "Python rules",
  "Secret scan",
  "File / network",
  "AI Brain",
  "Prompt Guard",
  "Policy engine",
];

const SEMICIRCLE_SEGMENTS = STAGES.slice(0, -1).map((_, index) => {
  const startX = 6.25 + index * 12.5;
  const endX = 6.25 + (index + 1) * 12.5;
  const isBottomArc = index % 2 === 0;

  return {
    d: isBottomArc
      ? `M ${startX} 38 C ${startX} 82, ${endX} 82, ${endX} 38`
      : `M ${startX} 38 C ${startX} -6, ${endX} -6, ${endX} 38`,
  };
});

export default function WorkflowRoadmap() {
  const [activeStage, setActiveStage] = useState(0);

  useEffect(() => {
    const prefersReducedMotion =
      typeof window !== "undefined" &&
      window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    const intervalId = window.setInterval(
      () => setActiveStage((stage) => (stage + 1) % STAGES.length),
      prefersReducedMotion ? 3000 : 1600,
    );
    return () => window.clearInterval(intervalId);
  }, []);

  const scanActive = activeStage >= 3;
  const verdictReached = activeStage >= 6;
  const released = activeStage === STAGES.length - 1;
  const interceptActive = activeStage === 1;
  const normalizeActive = activeStage === 2;
  const sandboxActive = activeStage === 3;
  const pythonActive = activeStage === 4;
  const aiBrainActive = activeStage === 5;
  const interceptedOrNormalized =
    activeStage === 0
      ? "Untrusted"
      : activeStage === 1
        ? "Intercepted"
        : "Normalized";

  return (
    <section
      className="workflow-roadmap-section"
      aria-labelledby="workflow-roadmap-title"
      data-testid="workflow-roadmap"
    >
      <div className="workflow-roadmap-canvas">
        <div className="workflow-roadmap-heading">
          <div>
            <h2
              id="workflow-roadmap-title"
              className="workflow-roadmap-title workflow-gold-title-shine"
              data-testid="workflow-roadmap-title"
            >
              The{" "}
              <span className="workflow-title-brand">IronClaw-Security</span>{" "}
              Front Gate Protocol
            </h2>
            <p
              className="workflow-roadmap-subtitle"
              data-testid="workflow-roadmap-subtitle"
            >
              <span className="workflow-gold-shine">
                Powerful Python Security
              </span>{" "}
              Built By Professionals with combined{" "}
              <span className="workflow-gold-shine">OSCP + CISSP</span>{" "}
              qualifications
            </p>
          </div>
          <p className="workflow-roadmap-explanation">
            <span className="workflow-gold-shine">Agent output</span> is{" "}
            <span className="workflow-gold-shine">isolated</span> in a{" "}
            <span className="workflow-gold-shine">sandbox</span> separate from
            the user&apos;s machine, then fully scanned instantly by our Python
            security system and{" "}
            <span className="workflow-gold-shine">AI brain</span> that we built
            especially for{" "}
            <span className="workflow-gold-shine">IronClaw-Security</span>,
            before it is released to the user&apos;s computer. Blocking threats
            that the user wouldn&apos;t even know were there.
          </p>
        </div>

        <div
          className="workflow-stage-track"
          aria-label="IronClaw-Security workflow stages"
        >
          <svg
            className="workflow-semicircle-track"
            viewBox="0 0 100 100"
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            {SEMICIRCLE_SEGMENTS.map((segment, index) => (
              <path
                key={segment.d}
                d={segment.d}
                className={[
                  "workflow-semicircle",
                  index < activeStage ? "is-complete" : "",
                  index === activeStage - 1 ? "is-active" : "",
                ].join(" ")}
              />
            ))}
          </svg>
          {STAGES.map((stage, index) => {
            const complete = index < activeStage;
            const active = index === activeStage;
            return (
              <div
                className={[
                  "workflow-stage-node",
                  complete ? "is-complete" : "",
                  active ? "is-active" : "",
                ].join(" ")}
                key={stage.short}
                data-testid={`workflow-stage-${index + 1}`}
              >
                <span className="workflow-stage-number">
                  {String(index + 1).padStart(2, "0")}
                </span>
                <span className="workflow-stage-name">{stage.short}</span>
              </div>
            );
          })}
        </div>

        <div className="workflow-roadmap-grid">
          <div
            className={[
              "workflow-output-card",
              interceptActive ? "is-intercept-active" : "",
              normalizeActive ? "is-normalize-active" : "",
            ].join(" ")}
            data-testid="workflow-output-card"
          >
            <span className="workflow-card-kicker">Agent output</span>
            <strong>{interceptedOrNormalized}</strong>
            <div className="workflow-output-lines" aria-hidden="true">
              <span />
              <span />
              <span />
            </div>
          </div>

          <div
            className={[
              "workflow-sandbox",
              activeStage >= 3 ? "is-active" : "",
              scanActive ? "is-scanned" : "",
              sandboxActive ? "is-sandbox-highlight" : "",
            ].join(" ")}
            data-testid="workflow-sandbox"
          >
            <div className="workflow-sandbox-header">
              <span>Fresh isolated sandbox</span>
              <span className="workflow-sandbox-status">
                {scanActive ? "Scanning" : "Ready"}
              </span>
            </div>
            <div className="workflow-sandbox-specs">
              <span>Separate from user machine</span>
              <span>Read-only</span>
              <span>No-network</span>
            </div>

            <div className="workflow-security-grid">
              {SECURITY_LAYERS.map((layer, index) => (
                <div
                  className={[
                    "workflow-security-item",
                    (pythonActive && index < 3) || (aiBrainActive && index >= 3)
                      ? "is-active"
                      : "",
                  ].join(" ")}
                  key={layer}
                  data-testid={`workflow-security-${index + 1}`}
                >
                  <span className="workflow-security-mark" />
                  {layer}
                </div>
              ))}
            </div>

            <div className="workflow-scan-beam" aria-hidden="true" />

            <div className="workflow-verdict-row">
              <div
                className={[
                  "workflow-verdict workflow-verdict-block",
                  verdictReached && !released ? "is-pending" : "",
                ].join(" ")}
              >
                <span>BLOCK</span>
                <strong>Withheld</strong>
              </div>
              <div
                className={[
                  "workflow-verdict workflow-verdict-allow",
                  released ? "is-released" : "",
                ].join(" ")}
              >
                <span>ALLOW</span>
                <strong>Release</strong>
              </div>
            </div>
          </div>

          <div
            className={[
              "workflow-release-card",
              released ? "is-visible" : "",
            ].join(" ")}
          >
            <span className="workflow-card-kicker">User workflow</span>
            <strong>
              {released ? "Clean output delivered" : "Delivery locked"}
            </strong>
          </div>
        </div>

        <div className="workflow-active-copy" aria-live="polite">
          <span>{String(activeStage + 1).padStart(2, "0")}</span>
          <div>
            <strong>{STAGES[activeStage].title}</strong>
            <p>{STAGES[activeStage].copy}</p>
          </div>
        </div>
      </div>
    </section>
  );
}
