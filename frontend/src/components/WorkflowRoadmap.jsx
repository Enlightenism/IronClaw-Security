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
  const progress = ((activeStage + 1) / STAGES.length) * 100;

  return (
    <section
      className="workflow-roadmap-section"
      aria-labelledby="workflow-roadmap-title"
      data-testid="workflow-roadmap"
    >
      <div className="workflow-roadmap-canvas">
        <div className="workflow-roadmap-heading">
          <div>
            <h2 id="workflow-roadmap-title">
              Powerful Python Security Built By Professionals with combined OSCP
              + CISSP qualifications
            </h2>
            <p className="workflow-roadmap-subtitle">
              The <span className="metal-gold-text">IronClaw-Security</span>{" "}
              Front Gate Protocol
            </p>
          </div>
          <p className="workflow-roadmap-explanation">
            Agent output is isolated in a sandbox separate from the user&apos;s
            machine, then fully scanned instantly by our Python security system
            and AI brain that we built especially for IronClaw-Security, before
            it is released to the user&apos;s computer. Blocking threats that
            the user wouldn&apos;t even know were there.
          </p>
        </div>

        <div
          className="workflow-stage-track"
          aria-label="IronClaw-Security workflow stages"
        >
          <div className="workflow-track-base" />
          <div
            className="workflow-track-progress"
            style={{ width: `${progress}%` }}
          />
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
          <div className="workflow-output-card">
            <span className="workflow-card-kicker">Agent output</span>
            <strong>{activeStage < 1 ? "Untrusted" : "Intercepted"}</strong>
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
            ].join(" ")}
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
                    activeStage >= 4 && index <= activeStage - 4
                      ? "is-active"
                      : "",
                  ].join(" ")}
                  key={layer}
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
