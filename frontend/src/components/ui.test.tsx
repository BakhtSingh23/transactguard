import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { FindingStatusBadge, Money, PaymentStatusBadge, SeverityBadge, StatePanel, duration, when } from "./ui";

describe("Money", () => {
  it("formats minor units in the given currency", () => {
    render(<Money amount={249900} currency="INR" />);
    expect(screen.getByText(/2,499/)).toBeInTheDocument();
  });

  it("falls back when the currency code is not known", () => {
    render(<Money amount={1234} currency="ZZZ" />);
    expect(screen.getByText(/12\.34/)).toBeInTheDocument();
  });
});

describe("severity", () => {
  it("shows severity as text, not colour alone", () => {
    render(<SeverityBadge severity="critical" />);
    expect(screen.getByText("critical")).toBeInTheDocument();
  });
});

describe("status badges", () => {
  it("reads payment statuses as words", () => {
    render(<PaymentStatusBadge status="partially_refunded" />);
    expect(screen.getByText("partially refunded")).toBeInTheDocument();
  });

  it("reads finding statuses as words", () => {
    render(<FindingStatusBadge status="accepted_risk" />);
    expect(screen.getByText("accepted risk")).toBeInTheDocument();
  });
});

describe("StatePanel", () => {
  it("explains a permission denial", () => {
    render(<StatePanel kind="denied" />);
    expect(screen.getByText("You do not have access")).toBeInTheDocument();
  });

  it("uses an alert role for errors", () => {
    render(<StatePanel kind="error" body="boom" />);
    expect(screen.getByRole("alert")).toHaveTextContent("boom");
  });

  it("announces loading politely", () => {
    render(<StatePanel kind="loading" />);
    expect(screen.getByRole("status")).toBeInTheDocument();
  });
});

describe("formatting helpers", () => {
  it("renders a dash for missing timestamps", () => {
    expect(when(null)).toBe("-");
    expect(when("not-a-date")).toBe("-");
  });

  it("computes a duration", () => {
    expect(duration("2026-12-22T10:00:00Z", "2026-12-22T10:00:30Z")).toBe("30.0s");
    expect(duration("2026-12-22T10:00:00Z", "2026-12-22T10:02:10Z")).toBe("2m 10s");
    expect(duration(null, null)).toBe("-");
  });
});
