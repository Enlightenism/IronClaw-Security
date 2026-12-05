import React from "react";
import { render, screen, cleanup, within } from "@testing-library/react";

jest.mock("@/hooks/useCountUp", () => ({
  useCountUp: (value) => value,
}));

jest.mock("framer-motion", () => {
  const React = require("react");

  return {
    AnimatePresence: ({ children }) => <>{children}</>,
    motion: {
      div: ({ children, ...props }) => {
        const filteredProps = { ...props };
        delete filteredProps.layout;
        delete filteredProps.initial;
        delete filteredProps.animate;
        delete filteredProps.exit;
        delete filteredProps.transition;
        return <div {...filteredProps}>{children}</div>;
      },
      tr: ({ children, ...props }) => {
        const filteredProps = { ...props };
        delete filteredProps.layout;
        delete filteredProps.initial;
        delete filteredProps.animate;
        delete filteredProps.exit;
        delete filteredProps.transition;
        return <tr {...filteredProps}>{children}</tr>;
      },
    },
  };
});

jest.mock("recharts", () => ({
  ResponsiveContainer: ({ children }) => (
    <div data-testid="responsive-container">{children}</div>
  ),
  BarChart: ({ children, data }) => (
    <div data-testid="bar-chart" data-points={data?.length ?? 0}>
      {children}
    </div>
  ),
  Bar: ({ children }) => <div data-testid="bar-series">{children}</div>,
  XAxis: () => <div data-testid="x-axis" />,
  YAxis: () => <div data-testid="y-axis" />,
  Tooltip: () => <div data-testid="chart-tooltip" />,
  CartesianGrid: () => <div data-testid="chart-grid" />,
  Cell: () => <div data-testid="chart-cell" />,
}));

import SecurityAnalysis from "@/components/dashboard/SecurityAnalysis";

const ATTACKS = [
  {
    id: "attack-1",
    timestamp: "2026-07-12T10:15:00.000Z",
    threat_type: "Prompt Injection",
    risk_score: 22,
    verdict: "BLOCK",
  },
  {
    id: "attack-2",
    timestamp: "2026-07-12T11:20:00.000Z",
    threat_type: "Secrets Leakage",
    risk_score: 74,
    verdict: "BLOCK",
  },
  {
    id: "attack-3",
    timestamp: "2026-07-12T12:45:00.000Z",
    threat_type: "Malware File",
    category: "detected_threat",
    risk_score: 91,
    verdict: "BLOCK",
  },
];

const DAILY_USAGE = [
  { label: "Mon", units: 11 },
  { label: "Tue", units: 17 },
  { label: "Wed", units: 23 },
  { label: "Thu", units: 29 },
  { label: "Fri", units: 31 },
  { label: "Sat", units: 19 },
  { label: "Sun", units: 13 },
];

describe("SecurityAnalysis", () => {
  beforeEach(() => {
    jest.useFakeTimers();
  });

  afterEach(() => {
    jest.clearAllTimers();
    jest.useRealTimers();
    cleanup();
  });

  it("renders the card heading and stat labels", () => {
    render(
      <SecurityAnalysis
        unitsToday={12}
        unitsWeek={45}
        dailyUsage={DAILY_USAGE}
        attacks={ATTACKS}
      />,
    );

    expect(screen.getByTestId("security-analysis-card")).toBeInTheDocument();
    expect(screen.getByText("Security Analysis")).toBeInTheDocument();
    expect(screen.getByText("Units used today")).toBeInTheDocument();
    expect(screen.getByText("Units used this week")).toBeInTheDocument();
  });

  it("renders a threat ticker and 7-day blocked-threat chart", () => {
    const dailyBlockedThreats = [
      { date: "2026-07-11", label: "Sat", blocked: 1 },
      { date: "2026-07-12", label: "Sun", blocked: 2 },
    ];

    render(
      <SecurityAnalysis
        unitsToday={120}
        unitsWeek={840}
        dailyUsage={DAILY_USAGE}
        dailyBlockedThreats={dailyBlockedThreats}
        attacks={ATTACKS}
      />,
    );

    expect(screen.getByTestId("threat-ticker")).toHaveTextContent(
      "Prompt Injection",
    );
    expect(screen.getByTestId("threat-ticker")).toHaveTextContent("Blocked");
    const tickerTimestamp = new Date(ATTACKS[0].timestamp).toLocaleString(
      undefined,
      {
        month: "short",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      },
    );
    expect(screen.getByTestId("threat-ticker")).toHaveTextContent(
      tickerTimestamp,
    );
    expect(
      screen.getByText("Threats blocked — last 7 days"),
    ).toBeInTheDocument();
  });

  it("renders live values immediately when incoming data is provided", () => {
    render(
      <SecurityAnalysis
        unitsToday={120}
        unitsWeek={840}
        dailyUsage={DAILY_USAGE}
        attacks={ATTACKS}
      />,
    );

    expect(screen.getByText("120")).toBeInTheDocument();
    expect(screen.getByText("840")).toBeInTheDocument();
    expect(screen.getByTestId("usage-chart")).toBeInTheDocument();
    expect(screen.getByTestId("attack-log")).toBeInTheDocument();
    expect(
      screen.queryByTestId("usage-chart-skeleton"),
    ).not.toBeInTheDocument();
    expect(screen.queryByTestId("attack-log-skeleton")).not.toBeInTheDocument();
  });

  it("renders cached populated results when remounted with empty props", () => {
    const { unmount } = render(
      <SecurityAnalysis
        unitsToday={333}
        unitsWeek={999}
        dailyUsage={DAILY_USAGE}
        attacks={ATTACKS}
      />,
    );

    expect(screen.getByText("333")).toBeInTheDocument();
    expect(screen.getByText("999")).toBeInTheDocument();
    expect(
      within(screen.getByTestId("attack-log")).getByText("Prompt Injection"),
    ).toBeInTheDocument();

    unmount();

    render(
      <SecurityAnalysis
        unitsToday={0}
        unitsWeek={0}
        dailyUsage={[]}
        attacks={[]}
      />,
    );

    expect(
      screen.queryByTestId("usage-chart-skeleton"),
    ).not.toBeInTheDocument();
    expect(screen.queryByTestId("attack-log-skeleton")).not.toBeInTheDocument();
    expect(screen.getByText("333")).toBeInTheDocument();
    expect(screen.getByText("999")).toBeInTheDocument();
    expect(
      within(screen.getByTestId("attack-log")).getByText("Prompt Injection"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("No threats recorded yet."),
    ).not.toBeInTheDocument();
  });

  it("updates the cache when newer incoming data arrives", () => {
    const { rerender, unmount } = render(
      <SecurityAnalysis
        unitsToday={10}
        unitsWeek={20}
        dailyUsage={DAILY_USAGE.slice(0, 3)}
        attacks={ATTACKS.slice(0, 1)}
      />,
    );

    expect(screen.getByText("10")).toBeInTheDocument();
    expect(screen.getByText("20")).toBeInTheDocument();
    expect(
      within(screen.getByTestId("attack-log")).getByText("Prompt Injection"),
    ).toBeInTheDocument();

    rerender(
      <SecurityAnalysis
        unitsToday={500}
        unitsWeek={1500}
        dailyUsage={DAILY_USAGE}
        attacks={ATTACKS}
      />,
    );

    expect(screen.getByText("500")).toBeInTheDocument();
    expect(screen.getByText("1,500")).toBeInTheDocument();
    expect(screen.getByText("Malware File")).toBeInTheDocument();

    unmount();

    render(
      <SecurityAnalysis
        unitsToday={0}
        unitsWeek={0}
        dailyUsage={[]}
        attacks={[]}
      />,
    );

    expect(screen.getByText("500")).toBeInTheDocument();
    expect(screen.getByText("1,500")).toBeInTheDocument();
    expect(screen.getByText("Malware File")).toBeInTheDocument();
  });

  it("renders seven blocked-threat chart points instead of unit usage points", () => {
    const dailyBlockedThreats = [
      { date: "2026-07-06", label: "Mon", blocked: 0 },
      { date: "2026-07-07", label: "Tue", blocked: 1 },
      { date: "2026-07-08", label: "Wed", blocked: 0 },
      { date: "2026-07-09", label: "Thu", blocked: 0 },
      { date: "2026-07-10", label: "Fri", blocked: 0 },
      { date: "2026-07-11", label: "Sat", blocked: 0 },
      { date: "2026-07-12", label: "Sun", blocked: 3 },
    ];

    render(
      <SecurityAnalysis
        unitsToday={12}
        unitsWeek={45}
        dailyUsage={DAILY_USAGE}
        dailyBlockedThreats={dailyBlockedThreats}
        attacks={ATTACKS}
      />,
    );

    expect(screen.getByTestId("bar-chart")).toHaveAttribute("data-points", "7");
    expect(screen.getAllByTestId("chart-cell")).toHaveLength(7);
  });

  it("aggregates attacks from the same day into one threat-chart point", () => {
    const sameDayAttacks = [
      {
        id: "same-day-1",
        timestamp: "2026-07-12T10:15:00.000Z",
        threat_type: "Prompt Injection",
        verdict: "BLOCK",
      },
      {
        id: "same-day-2",
        timestamp: "2026-07-12T18:45:00.000Z",
        threat_type: "Credential Exposure",
        verdict: "BLOCK",
      },
    ];

    render(
      <SecurityAnalysis
        unitsToday={12}
        unitsWeek={45}
        dailyBlockedThreats={[{ date: "2026-07-12", label: "Sun", blocked: 2 }]}
        attacks={sameDayAttacks}
      />,
    );

    expect(screen.getByTestId("threat-ticker")).toHaveTextContent("Blocked");
    expect(screen.getByTestId("bar-chart")).toBeInTheDocument();
  });

  it("renders attack rows with timestamp, threat, and a Blocked verdict", () => {
    render(
      <SecurityAnalysis
        unitsToday={12}
        unitsWeek={45}
        dailyUsage={DAILY_USAGE}
        attacks={ATTACKS}
      />,
    );

    const attackLog = within(screen.getByTestId("attack-log"));
    expect(attackLog.getByText("Prompt Injection")).toBeInTheDocument();
    expect(attackLog.getByText("Secrets Leakage")).toBeInTheDocument();
    expect(attackLog.getByText("Malware File")).toBeInTheDocument();
    expect(screen.queryByText("Risk")).not.toBeInTheDocument();
    expect(screen.queryByText("22")).not.toBeInTheDocument();
    expect(
      within(screen.getByTestId("attack-log")).getAllByText("Blocked"),
    ).toHaveLength(ATTACKS.length);
    expect(screen.queryByText("BLOCK")).not.toBeInTheDocument();
    expect(screen.queryByText("ALLOW")).not.toBeInTheDocument();
  });

  it("shows the all-time blocked attacks total in the live attack log", () => {
    render(
      <SecurityAnalysis
        unitsToday={12}
        unitsWeek={45}
        dailyUsage={DAILY_USAGE}
        attacks={ATTACKS}
        blockedAttacksTotal={1234}
      />,
    );

    const total = screen.getByTestId("attack-log-blocked-total");
    expect(total).toHaveTextContent("Total blocked attacks: 1,234");
    expect(screen.getByTestId("attack-log")).toBeInTheDocument();
  });

  it("falls back to empty attack state when attacks are empty with live incoming stats", () => {
    render(
      <SecurityAnalysis
        unitsToday={7}
        unitsWeek={21}
        dailyUsage={DAILY_USAGE}
        attacks={[]}
      />,
    );

    expect(screen.getByTestId("attack-log")).toBeInTheDocument();
    expect(
      within(screen.getByTestId("threat-ticker")).getByText(
        "No threats recorded yet.",
      ),
    ).toBeInTheDocument();
  });

  it("does not show loading skeletons on a later empty mount after cache has already been populated", () => {
    const { unmount } = render(
      <SecurityAnalysis
        unitsToday={120}
        unitsWeek={840}
        dailyUsage={DAILY_USAGE}
        attacks={ATTACKS}
      />,
    );

    unmount();

    render(
      <SecurityAnalysis
        unitsToday={0}
        unitsWeek={0}
        dailyUsage={[]}
        attacks={[]}
      />,
    );

    expect(
      screen.queryByTestId("skeleton-units-used-today"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("skeleton-units-used-this-week"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("usage-chart-skeleton"),
    ).not.toBeInTheDocument();
    expect(screen.queryByTestId("attack-log-skeleton")).not.toBeInTheDocument();
    expect(screen.getByTestId("usage-chart")).toBeInTheDocument();
    expect(screen.getByTestId("attack-log")).toBeInTheDocument();
    expect(screen.getByText("120")).toBeInTheDocument();
    expect(screen.getByText("840")).toBeInTheDocument();
  });

  it("labels incomplete scans as precautionary blocks", () => {
    render(
      <SecurityAnalysis
        unitsToday={12}
        unitsWeek={45}
        dailyUsage={DAILY_USAGE}
        attacks={[
          {
            id: "incomplete-1",
            timestamp: "2026-07-12T12:45:00.000Z",
            threat_type: "scan_incomplete",
            category: "scan_incomplete",
            verdict: "BLOCK",
          },
        ]}
      />,
    );

    expect(
      screen.getByText("Scan incomplete - blocked as precaution"),
    ).toBeInTheDocument();
  });
});
