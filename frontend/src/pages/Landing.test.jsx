import {
  render,
  screen,
  fireEvent,
  waitFor,
  act,
  within,
} from "@testing-library/react";
import Landing from "@/pages/Landing";
import { useAuth } from "@/context/AuthContext";
import {
  computeCounterValue,
  LANDING_COUNTER_FALLBACKS,
  resetLandingCounters,
  syncLandingCounters,
  useLandingCounter,
} from "@/lib/landingCounters";
import { supabase } from "@/lib/supabase";
import { MemoryRouter } from "react-router-dom";

const mockNavigate = jest.fn();
const mockUseAuth = useAuth;
const mockSaveCookieConsent = jest.fn();

jest.mock("framer-motion", () => {
  const React = require("react");

  const createMotionComponent = (tagName) => {
    const MotionComponent = ({ children, ...props }) => {
      const filteredProps = { ...props };

      delete filteredProps.variants;
      delete filteredProps.initial;
      delete filteredProps.animate;
      delete filteredProps.custom;
      delete filteredProps.whileInView;
      delete filteredProps.viewport;
      delete filteredProps.transition;
      delete filteredProps.exit;

      return React.createElement(tagName, filteredProps, children);
    };

    MotionComponent.displayName = `MockMotion${tagName.toUpperCase()}`;
    return MotionComponent;
  };

  return {
    motion: {
      div: createMotionComponent("div"),
      h1: createMotionComponent("h1"),
      h2: createMotionComponent("h2"),
      h3: createMotionComponent("h3"),
      p: createMotionComponent("p"),
      section: createMotionComponent("section"),
      ul: createMotionComponent("ul"),
      li: createMotionComponent("li"),
      span: createMotionComponent("span"),
      button: createMotionComponent("button"),
    },
  };
});

jest.mock("@/hooks/useCountUp", () => ({
  useCountUp: (value) => value,
}));

jest.mock("@/components/AuthModal", () => {
  const MockAuthModal = (props) => (
    <div
      data-testid="auth-modal"
      data-open={props.open ? "true" : "false"}
      data-mode={props.initialMode}
    />
  );

  MockAuthModal.displayName = "MockAuthModal";

  return MockAuthModal;
});

jest.mock("@/components/ParticleField", () => {
  const MockParticleField = (props) => (
    <div
      data-testid="particle-field"
      data-paused={props.paused ? "true" : "false"}
    />
  );

  MockParticleField.displayName = "MockParticleField";

  return MockParticleField;
});

jest.mock("@/context/AuthContext", () => ({
  useAuth: jest.fn(),
}));

jest.mock("@/lib/supabase", () => ({
  supabase: { rpc: jest.fn() },
}));

jest.mock("@/lib/api", () => ({
  cyberNews: {
    get: jest.fn(() => new Promise(() => {})),
  },
}));

jest.mock("@/lib/landingCounters", () => ({
  ...jest.requireActual("@/lib/landingCounters"),
  useLandingCounter: jest.fn(),
}));

jest.mock("react-router-dom", () => {
  const actual = jest.requireActual("react-router-dom");

  const MockMemoryRouter = ({ children, future }) => (
    <actual.MemoryRouter
      future={{
        v7_startTransition: true,
        v7_relativeSplatPath: true,
        ...(future || {}),
      }}
    >
      {children}
    </actual.MemoryRouter>
  );

  MockMemoryRouter.displayName = "MockMemoryRouter";

  return {
    ...actual,
    useNavigate: () => mockNavigate,
    MemoryRouter: MockMemoryRouter,
  };
});

const flushPromises = async () => {
  await act(async () => {
    await Promise.resolve();
  });
};

const renderLanding = async (authState = { user: null }) => {
  mockUseAuth.mockReturnValue({
    cookieConsent: null,
    saveCookieConsent: mockSaveCookieConsent,
    ...authState,
  });

  let result;
  await act(async () => {
    result = render(
      <MemoryRouter>
        <Landing />
      </MemoryRouter>,
    );
  });

  await flushPromises();
  return result;
};

const START_MS = Date.UTC(2026, 9, 13, 6, 0, 0);
const HOUR_MS = 60 * 60 * 1000;
const MIN_KEY_PREFIX = "ironclaw:landing-counter-min:";

const formatCount = (value) => value.toLocaleString();
const parseCount = (text) => Number(text.replace(/,/g, ""));

const readCounters = () => ({
  threat: screen.getByTestId("threat-counter").textContent,
  users: screen.getByTestId("user-counter").textContent,
});

const expectedFormula = (nowMs) => ({
  threat: formatCount(
    computeCounterValue(LANDING_COUNTER_FALLBACKS.threats_blocked, nowMs),
  ),
  users: formatCount(
    computeCounterValue(LANDING_COUNTER_FALLBACKS.engineers_protected, nowMs),
  ),
});

const buildServerRow = (counterKey, value, nowMs) => {
  const config = LANDING_COUNTER_FALLBACKS[counterKey];

  return {
    counter_key: counterKey,
    value,
    server_time: new Date(nowMs).toISOString(),
    anchor_value: config.anchorValue,
    anchor_at: new Date(config.anchorAtMs).toISOString(),
    tick_seconds: config.tickMs / 1000,
    step_min: config.stepMin,
    step_max: config.stepMax,
    seed: config.seed,
  };
};

const installMemoryStorage = (initial = {}) => {
  const entries = new Map(Object.entries(initial));

  Object.defineProperty(window, "localStorage", {
    value: {
      getItem: jest.fn((key) => (entries.has(key) ? entries.get(key) : null)),
      setItem: jest.fn((key, value) => {
        entries.set(key, String(value));
      }),
      removeItem: jest.fn((key) => {
        entries.delete(key);
      }),
      clear: jest.fn(() => entries.clear()),
    },
    configurable: true,
  });

  return entries;
};

const freezeTimeAt = (nowMs) => {
  jest.useFakeTimers();
  jest.setSystemTime(new Date(nowMs));
};

describe("Landing", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockSaveCookieConsent.mockResolvedValue(undefined);
    resetLandingCounters();

    useLandingCounter.mockImplementation(
      jest.requireActual("@/lib/landingCounters").useLandingCounter,
    );
    supabase.rpc.mockResolvedValue({ data: [], error: null });

    Object.defineProperty(window, "localStorage", {
      value: {
        getItem: jest.fn(() => null),
        setItem: jest.fn(),
        removeItem: jest.fn(),
        clear: jest.fn(),
      },
      configurable: true,
    });

    window.requestIdleCallback = jest.fn((cb) => {
      const result = cb({ didTimeout: false, timeRemaining: () => 50 });
      return result ?? 1;
    });

    window.cancelIdleCallback = jest.fn();
    window.requestAnimationFrame = jest.fn((callback) => {
      const id = Math.random() * 10000;
      window.__queuedRaf = window.__queuedRaf || [];
      window.__queuedRaf.push(callback);
      return id;
    });
    window.cancelAnimationFrame = jest.fn();
  });

  afterEach(() => {
    resetLandingCounters();
    jest.useRealTimers();
  });

  // First render in this file is cold (full Landing tree in jsdom) and can exceed
  // Jest's 5s default under parallel load; a timeout here would leave its pending act
  // overlapping the next test.
  it("renders hero content on first paint", async () => {
    await renderLanding();

    expect(screen.getByTestId("brand-logo")).toBeInTheDocument();
    expect(screen.getByText(/Complete Cyber Security/i)).toBeInTheDocument();
    expect(screen.getByTestId("hero-signin-btn")).toBeInTheDocument();
    expect(screen.getByTestId("hero-signup-btn")).toBeInTheDocument();
    expect(screen.getByTestId("threat-counter")).toBeInTheDocument();
    expect(screen.getByTestId("user-counter")).toBeInTheDocument();
  }, 20000);

  it("shows the cookie banner until a consent choice is saved", async () => {
    await renderLanding();

    expect(screen.getByTestId("cookie-banner")).toBeInTheDocument();
    expect(screen.getByTestId("cookie-accept-btn")).toBeInTheDocument();
    expect(screen.getByTestId("cookie-deny-btn")).toBeInTheDocument();
    expect(screen.getByTestId("cookie-banner")).toHaveTextContent(
      "We use only essential cookies that are strictly necessary",
    );
  });

  it("saves accepted cookie consent and dismisses the banner", async () => {
    await renderLanding();

    await act(async () => {
      fireEvent.click(screen.getByTestId("cookie-accept-btn"));
      await Promise.resolve();
    });

    expect(mockSaveCookieConsent).toHaveBeenCalledWith("accepted");
    expect(screen.queryByTestId("cookie-banner")).not.toBeInTheDocument();
  });

  it("saves denied cookie consent and dismisses the banner", async () => {
    await renderLanding();

    await act(async () => {
      fireEvent.click(screen.getByTestId("cookie-deny-btn"));
      await Promise.resolve();
    });

    expect(mockSaveCookieConsent).toHaveBeenCalledWith("denied");
    expect(screen.queryByTestId("cookie-banner")).not.toBeInTheDocument();
  });

  it("does not show the cookie banner on landing mount after consent was accepted", async () => {
    await renderLanding({ user: null, cookieConsent: "accepted" });

    expect(screen.queryByTestId("cookie-banner")).not.toBeInTheDocument();
  });

  it("shows the cookie banner again after denied consent", async () => {
    await renderLanding({ user: null, cookieConsent: "denied" });

    expect(screen.getByTestId("cookie-banner")).toBeInTheDocument();
  });

  it("shows the server value for each counter key", async () => {
    const nowMs = START_MS + HOUR_MS;
    freezeTimeAt(nowMs);
    installMemoryStorage();
    supabase.rpc.mockResolvedValue({
      data: [
        buildServerRow("threats_blocked", 987654, nowMs),
        buildServerRow("engineers_protected", 456789, nowMs),
      ],
      error: null,
    });

    await renderLanding();
    await act(async () => {
      await syncLandingCounters();
    });

    expect(supabase.rpc).toHaveBeenCalledWith("get_landing_counters");
    expect(useLandingCounter).toHaveBeenCalledWith("threats_blocked");
    expect(useLandingCounter).toHaveBeenCalledWith("engineers_protected");
    expect(readCounters()).toEqual({
      threat: formatCount(987654),
      users: formatCount(456789),
    });
  });

  it("shows the local formula value when the counter request fails", async () => {
    const nowMs = START_MS + 5 * HOUR_MS;
    freezeTimeAt(nowMs);
    installMemoryStorage();
    supabase.rpc.mockRejectedValue(new Error("offline"));

    await renderLanding();
    await act(async () => {
      await syncLandingCounters();
    });

    const shown = readCounters();

    expect(supabase.rpc).toHaveBeenCalledWith("get_landing_counters");
    expect(shown).toEqual(expectedFormula(nowMs));
    expect(parseCount(shown.threat)).toBeGreaterThan(732);
    expect(parseCount(shown.users)).toBeGreaterThan(344);
  });

  it("never displays less than the saved minimum", async () => {
    const nowMs = START_MS + HOUR_MS;
    const savedThreat = 7654321;
    const savedUsers = 1234567;
    freezeTimeAt(nowMs);
    installMemoryStorage({
      [`${MIN_KEY_PREFIX}threats_blocked`]: String(savedThreat),
      [`${MIN_KEY_PREFIX}engineers_protected`]: String(savedUsers),
    });
    const lowerServerState = expectedFormula(nowMs);
    supabase.rpc.mockResolvedValue({
      data: [
        buildServerRow(
          "threats_blocked",
          parseCount(lowerServerState.threat),
          nowMs,
        ),
        buildServerRow(
          "engineers_protected",
          parseCount(lowerServerState.users),
          nowMs,
        ),
      ],
      error: null,
    });

    await renderLanding();

    expect(readCounters()).toEqual({
      threat: formatCount(savedThreat),
      users: formatCount(savedUsers),
    });

    await act(async () => {
      await syncLandingCounters();
    });
    act(() => {
      jest.advanceTimersByTime(10 * 60 * 1000);
    });

    expect(readCounters()).toEqual({
      threat: formatCount(savedThreat),
      users: formatCount(savedUsers),
    });
  });

  it("shows the same value on two fresh devices at the same time", async () => {
    const nowMs = START_MS + 3 * HOUR_MS + 123456;
    freezeTimeAt(nowMs);
    installMemoryStorage();
    supabase.rpc.mockRejectedValue(new Error("offline"));

    const deviceA = await renderLanding();
    const shownByA = readCounters();
    deviceA.unmount();

    resetLandingCounters();
    installMemoryStorage();

    await renderLanding();
    const shownByB = readCounters();

    expect(shownByB).toEqual(shownByA);
    expect(shownByA).toEqual(expectedFormula(nowMs));
  });

  it("never falls back to 732 or 344 after the start time, even after 24 hours away", async () => {
    installMemoryStorage();
    freezeTimeAt(START_MS + HOUR_MS);
    supabase.rpc.mockRejectedValue(new Error("offline"));

    const firstVisit = await renderLanding();
    const before = readCounters();
    firstVisit.unmount();
    resetLandingCounters();

    const returnMs = START_MS + 31 * HOUR_MS;
    jest.setSystemTime(new Date(returnMs));

    await renderLanding();
    const after = readCounters();

    expect(after).toEqual(expectedFormula(returnMs));
    expect(parseCount(after.threat)).toBeGreaterThan(parseCount(before.threat));
    expect(parseCount(after.users)).toBeGreaterThan(parseCount(before.users));
    expect(parseCount(after.threat)).toBeGreaterThan(732);
    expect(parseCount(after.users)).toBeGreaterThan(344);
    expect(after.threat).not.toBe(formatCount(732));
    expect(after.users).not.toBe(formatCount(344));
  });

  it("opens signin auth modal when signin is clicked and no user exists", async () => {
    await renderLanding({ user: null });

    await act(async () => {
      fireEvent.click(screen.getByTestId("hero-signin-btn"));
    });

    await waitFor(() => {
      expect(screen.getByTestId("auth-modal")).toHaveAttribute(
        "data-open",
        "true",
      );
      expect(screen.getByTestId("auth-modal")).toHaveAttribute(
        "data-mode",
        "signin",
      );
    });
  });

  it("opens signup auth modal when signup is clicked and no user exists", async () => {
    await renderLanding({ user: null });

    await act(async () => {
      fireEvent.click(screen.getByTestId("hero-signup-btn"));
    });

    await waitFor(() => {
      expect(screen.getByTestId("auth-modal")).toHaveAttribute(
        "data-open",
        "true",
      );
      expect(screen.getByTestId("auth-modal")).toHaveAttribute(
        "data-mode",
        "signup",
      );
    });
  });

  it("navigates authenticated users to dashboard instead of opening modal", async () => {
    await renderLanding({ user: { id: "user-1" } });

    await act(async () => {
      fireEvent.click(screen.getByTestId("nav-signin-btn"));
    });

    expect(mockNavigate).toHaveBeenCalledWith("/dashboard");
    expect(screen.getByTestId("auth-modal")).toHaveAttribute(
      "data-open",
      "false",
    );
  });

  it("lazy-loads ParticleField after idle callback", async () => {
    await renderLanding();

    await waitFor(() => {
      expect(window.requestIdleCallback).toHaveBeenCalled();
      expect(screen.getByTestId("particle-field")).toBeInTheDocument();
    });
  });

  it("pauses the background particle field while the auth modal is open", async () => {
    await renderLanding({ user: null });

    await waitFor(() => {
      expect(screen.getByTestId("particle-field")).toBeInTheDocument();
    });

    expect(screen.getByTestId("particle-field")).toHaveAttribute(
      "data-paused",
      "false",
    );

    await act(async () => {
      fireEvent.click(screen.getByTestId("hero-signin-btn"));
    });

    await waitFor(() => {
      expect(screen.getByTestId("auth-modal")).toHaveAttribute(
        "data-open",
        "true",
      );
      expect(screen.getByTestId("particle-field")).toHaveAttribute(
        "data-paused",
        "true",
      );
    });
  });

  it("throttles feature-card hover glow updates to animation frames", async () => {
    await renderLanding();

    const featureCard = screen.getByTestId("feature-card-0");
    featureCard.getBoundingClientRect = jest.fn(() => ({
      left: 20,
      top: 30,
      width: 200,
      height: 180,
    }));

    fireEvent.mouseMove(featureCard, {
      clientX: 100,
      clientY: 140,
    });
    fireEvent.mouseMove(featureCard, {
      clientX: 125,
      clientY: 165,
    });

    expect(window.requestAnimationFrame).toHaveBeenCalledTimes(1);

    const queuedFrame = window.__queuedRaf[0];
    queuedFrame();

    expect(featureCard.style.getPropertyValue("--mx")).toBe("80px");
    expect(featureCard.style.getPropertyValue("--my")).toBe("110px");
  });

  it("renders below-fold sections on first paint", async () => {
    await renderLanding();

    expect(screen.getByTestId("credits-section")).toBeInTheDocument();
    expect(screen.getByTestId("footer-getstarted-btn")).toBeInTheDocument();
    expect(screen.getByTestId("feature-card-0")).toBeInTheDocument();
    expect(screen.getByTestId("feature-card-14")).toBeInTheDocument();
  });

  it("renders Team and Enterprise package cards with BEST DEAL above Enterprise", async () => {
    await renderLanding();

    const team = screen.getByTestId("team-package-section");
    expect(team).toHaveTextContent("Team Package");
    expect(team).toHaveTextContent("$90");
    expect(team).toHaveTextContent("25,000 units");
    expect(screen.getByTestId("team-agents-protected-line")).toHaveTextContent(
      "625,000,000 tokens",
    );

    const badge = screen.getByTestId("best-deal-badge");
    const enterprise = screen.getByTestId("enterprise-agents-protected-line");
    expect(badge).toHaveTextContent("BEST DEAL");
    expect(enterprise).toHaveTextContent("1,500,000,000 tokens");
    const enterpriseCard = screen.getByTestId("enterprise-package-section");
    expect(enterpriseCard).toHaveTextContent("Enterprise Package");
    expect(enterpriseCard).toHaveTextContent("$180");
    expect(enterprise).toHaveTextContent("60,000 units");
    expect(
      badge.compareDocumentPosition(enterprise) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });

  it("renders the package carousel with the three packages", async () => {
    await renderLanding();

    const carousel = screen.getByTestId("package-carousel");
    expect(carousel).toHaveTextContent("Starter Package");
    expect(carousel).toHaveTextContent("Team Package");
    expect(carousel).toHaveTextContent("Enterprise Package");
    expect(screen.getByTestId("credits-section")).toBeInTheDocument();
  });

  it("renders platform token costs with logos and model-specific prices", async () => {
    await renderLanding();

    expect(screen.getByTestId("platform-token-costs")).toHaveTextContent(
      "What 125 Million Output Tokens Cost on Each Platform",
    );
    expect(screen.getByTestId("platform-token-costs")).toHaveTextContent(
      "Protected with the starter package for $20",
    );

    const costRows = [
      "claude-sonnet",
      "claude-opus",
      "cursor",
      "github-copilot",
      "google-antigravity",
      "openclaw-haiku",
      "openclaw-hermes",
      "hermes-kimi",
      "hermes-405b",
      "goose-gpt",
      "goose-qwen",
    ];

    costRows.forEach((id) => {
      const row = screen.getByTestId(`platform-token-cost-${id}`);
      expect(row).toBeInTheDocument();
      expect(
        row.querySelector("img, .platform-token-cost-logo"),
      ).toBeInTheDocument();
    });

    expect(
      screen.getByTestId("platform-token-cost-claude-sonnet"),
    ).toHaveTextContent("Claude Code (Sonnet 4.6, API)");
    expect(
      screen.getByTestId("platform-token-cost-claude-sonnet"),
    ).toHaveTextContent("$1,875");
    expect(
      screen.getByTestId("platform-token-cost-claude-opus"),
    ).toHaveTextContent("$3,125");
    expect(
      screen.getByTestId("platform-token-cost-google-antigravity"),
    ).toHaveTextContent("An estimated $469");
    expect(
      screen.getByTestId("platform-token-cost-openclaw-haiku"),
    ).toHaveTextContent("Claude Haiku 4.5");
    expect(
      screen.getByTestId("platform-token-cost-goose-qwen"),
    ).toHaveTextContent("Qwen3 Coder 480B");
    expect(
      screen.getByTestId("platform-token-cost-openclaw-hermes"),
    ).toHaveTextContent("$50");
    expect(
      screen
        .getByTestId("platform-token-cost-cursor")
        .querySelector(".platform-token-cost-logo-cursor"),
    ).toBeInTheDocument();
    expect(
      screen
        .getByTestId("platform-token-cost-hermes-kimi")
        .querySelector(".platform-token-cost-logo-hermes"),
    ).toBeInTheDocument();
    expect(
      screen
        .getByTestId("platform-token-cost-goose-gpt")
        .querySelector(".platform-token-cost-logo-goose"),
    ).toBeInTheDocument();
    expect(screen.getByTestId("platform-token-costs")).toHaveTextContent(
      "Open-source agents are free to install",
    );
  });

  it("cycles the package cards: hold, dissolve, then the next card appears", async () => {
    jest.useFakeTimers();
    await renderLanding();

    const starter = screen
      .getByTestId("credits-section")
      .closest(".package-stage-item");
    const team = screen
      .getByTestId("team-package-section")
      .closest(".package-stage-item");
    expect(starter).toHaveClass("package-appear-shimmer");
    expect(team).not.toHaveClass("package-appear-spin");

    await act(async () => {
      jest.advanceTimersByTime(5000);
    });
    expect(starter).toHaveClass("is-dissolving");

    await act(async () => {
      jest.advanceTimersByTime(1000);
    });
    expect(starter).not.toHaveClass("is-dissolving");
    expect(team).toHaveClass("package-appear-spin");
  });

  it("renders fifteen enforcement layers and leading indirect prompt injection", async () => {
    await renderLanding();

    const layers = screen.getByText("15 enforcement layers");
    const ticker = screen.getByRole("region", {
      name: "Platforms protected by IronClaw Security",
    });
    const protection = screen.getByText("Protection From:");
    const platformTitle = screen.getByRole("heading", {
      name: /Platforms Protected By Gen 1 IronClaw-Security/,
    });
    expect(
      layers.compareDocumentPosition(protection) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    expect(
      protection.compareDocumentPosition(platformTitle) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    expect(
      platformTitle.compareDocumentPosition(ticker) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    expect(within(ticker).getAllByText("Claude Code").length).toBeGreaterThan(
      0,
    );
    expect(
      within(ticker).getAllByText("GitHub Copilot").length,
    ).toBeGreaterThan(0);
    expect(
      layers.compareDocumentPosition(protection) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    expect(
      within(screen.getByTestId("feature-card-0")).getByText(
        /Indirect Prompt Injection/,
      ),
    ).toBeInTheDocument();
    expect(
      within(screen.getByTestId("feature-card-1")).getByText(
        /Direct Prompt Injection/,
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /leading cause of threat to users across AI agent platforms/i,
      ),
    ).toBeInTheDocument();
    expect(screen.getByTestId("feature-card-14")).toBeInTheDocument();
  });

  it("keeps below-fold sections visible without requiring scroll", async () => {
    await renderLanding();

    await act(async () => {
      fireEvent.scroll(window);
    });

    await waitFor(() => {
      expect(screen.getByTestId("credits-section")).toBeInTheDocument();
      expect(screen.getByTestId("footer-getstarted-btn")).toBeInTheDocument();
      expect(screen.getByTestId("feature-card-0")).toBeInTheDocument();
      expect(screen.getByTestId("feature-card-13")).toBeInTheDocument();
    });
  });

  it("reveals below-fold sections when auth is opened before scrolling", async () => {
    await renderLanding();

    await act(async () => {
      fireEvent.click(screen.getByTestId("nav-signup-btn"));
    });

    await waitFor(() => {
      expect(screen.getByTestId("credits-section")).toBeInTheDocument();
      expect(screen.getByTestId("feature-card-0")).toBeInTheDocument();
      expect(screen.getByTestId("auth-modal")).toHaveAttribute(
        "data-open",
        "true",
      );
      expect(screen.getByTestId("auth-modal")).toHaveAttribute(
        "data-mode",
        "signup",
      );
    });
  });

  it("renders footer links after below-fold content is revealed", async () => {
    await renderLanding();

    await act(async () => {
      fireEvent.scroll(window);
    });

    await waitFor(() => {
      expect(screen.getByTestId("footer-privacy-link")).toBeInTheDocument();
      expect(screen.getByTestId("footer-terms-link")).toBeInTheDocument();
      expect(screen.getByTestId("powered-by")).toBeInTheDocument();
    });
  });

  it("renders the floating contact bubble and opens the contact form", async () => {
    await renderLanding();

    const bubble = screen.getByTestId("contact-bubble");
    expect(bubble).toHaveTextContent("CONTACT");

    fireEvent.click(bubble);

    expect(await screen.findByTestId("contact-form")).toBeInTheDocument();
  });

  it("renders free learning resources above the existing footer info", async () => {
    await renderLanding();

    await act(async () => {
      fireEvent.scroll(window);
    });

    await waitFor(() => {
      expect(screen.getByTestId("footer-resources")).toBeInTheDocument();
    });
    expect(screen.getByText("Cyber Security")).toBeInTheDocument();

    const expectedHrefs = [
      "https://tryhackme.com",
      "https://www.netacad.com",
      "https://portswigger.net/web-security",
      "https://overthewire.org",
      "https://owasp.org",
    ];
    expectedHrefs.forEach((href, i) => {
      const link = screen.getByTestId(`footer-resource-link-${i}`);
      expect(link).toHaveAttribute("href", href);
      expect(link).toHaveAttribute("target", "_blank");
      expect(link).toHaveAttribute("rel", "noopener noreferrer");
    });

    const resources = screen.getByTestId("footer-resources");
    const powered = screen.getByTestId("powered-by");
    expect(
      resources.compareDocumentPosition(powered) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });

  it("describes binary verdicts and full block as sandbox termination", async () => {
    await renderLanding();

    expect(
      screen.getByText(/returning only allow or block verdicts/),
    ).toBeInTheDocument();
    expect(screen.getByText(/Full Block/)).toBeInTheDocument();
    expect(
      screen.getByText(
        /Every agent output enters a fresh isolated sandbox immediately through the IronClaw-Security front gate/,
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /no original output reaches the platform or user until the sandbox verdict is allow/,
      ),
    ).toBeInTheDocument();
  });

  it("renders the looping IronClaw-Security front gate roadmap", async () => {
    await renderLanding();

    const workflow = screen.getByTestId("workflow-roadmap");
    expect(workflow).toBeInTheDocument();
    expect(
      within(workflow).getByRole("heading", {
        name: /The IronClaw-Security Front Gate Protocol/i,
      }),
    ).toBeInTheDocument();
    const roadmapTitle = within(workflow).getByTestId("workflow-roadmap-title");
    expect(roadmapTitle).toHaveClass("workflow-roadmap-external-title");
    expect(
      roadmapTitle.compareDocumentPosition(
        workflow.querySelector(".workflow-roadmap-canvas"),
      ) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    expect(
      within(workflow).getByTestId("workflow-roadmap-subtitle").textContent,
    ).toMatch(/Powerful Python Security.*OSCP \+ CISSP/i);
    expect(within(workflow).getByText("Python rules")).toBeInTheDocument();
    expect(within(workflow).getByText("Prompt Guard")).toBeInTheDocument();
    expect(
      within(workflow).getByText(/separate from the user's machine/i),
    ).toBeInTheDocument();
    expect(within(workflow).queryByText("Claude Code")).not.toBeInTheDocument();

    for (let stage = 1; stage <= 8; stage += 1) {
      expect(screen.getByTestId(`workflow-stage-${stage}`)).toBeInTheDocument();
    }
  });

  it("highlights the matching protocol box and security cards at each stage", async () => {
    jest.useFakeTimers();
    await renderLanding();

    const advanceToStage = async (stageNumber) => {
      await act(async () => {
        jest.advanceTimersByTime(1600 * stageNumber);
      });
    };

    await advanceToStage(1);
    expect(screen.getByTestId("workflow-output-card")).toHaveClass(
      "is-intercept-active",
    );

    await advanceToStage(1);
    expect(screen.getByTestId("workflow-output-card")).toHaveClass(
      "is-normalize-active",
    );
    expect(
      within(screen.getByTestId("workflow-output-card")).getByText(
        "Normalized",
      ),
    ).toBeInTheDocument();

    await advanceToStage(1);
    expect(screen.getByTestId("workflow-sandbox")).toHaveClass(
      "is-sandbox-highlight",
    );

    await advanceToStage(1);
    for (const testId of [
      "workflow-security-1",
      "workflow-security-2",
      "workflow-security-3",
    ]) {
      expect(screen.getByTestId(testId)).toHaveClass("is-active");
    }

    await advanceToStage(1);
    for (const testId of [
      "workflow-security-4",
      "workflow-security-5",
      "workflow-security-6",
    ]) {
      expect(screen.getByTestId(testId)).toHaveClass("is-active");
    }
  });
});
