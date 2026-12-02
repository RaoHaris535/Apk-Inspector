import { describe, expect, test } from "vitest";

import {
  type ComparisonReport,
  comparisonDifferenceCount,
  comparisonVerdict,
} from "./report";

function comparison(overrides: Partial<ComparisonReport["differences"]> = {}) {
  return {
    differences: {
      identical_file: false,
      package_name_matches: true,
      signing_certificate_matches: true,
      added_permissions: [],
      removed_permissions: [],
      added_components: [],
      removed_components: [],
      added_urls: [],
      removed_urls: [],
      added_native_libraries: [],
      removed_native_libraries: [],
      risk_score_delta: 0,
      ...overrides,
    },
  } as ComparisonReport;
}

describe("comparison verdict", () => {
  test("marks matching hashes as identical", () => {
    expect(comparisonVerdict(comparison({ identical_file: true }))).toBe("identical");
  });

  test("marks different hashes with matching attributes as similar", () => {
    const report = comparison();

    expect(comparisonVerdict(report)).toBe("similar");
    expect(comparisonDifferenceCount(report)).toBe(0);
  });

  test("marks and counts exact security-relevant differences", () => {
    const report = comparison({
      signing_certificate_matches: false,
      added_permissions: ["android.permission.CAMERA"],
      risk_score_delta: 10,
    });

    expect(comparisonVerdict(report)).toBe("different");
    expect(comparisonDifferenceCount(report)).toBe(3);
  });
});
