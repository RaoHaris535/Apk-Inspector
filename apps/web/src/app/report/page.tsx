import type { Metadata } from "next";

import { ReportView } from "@/components/report-view";

export const metadata: Metadata = {
  title: "APK report · APKInspector",
  description: "APKInspector static analysis and trusted APK comparison report.",
};

export default function ReportPage() {
  return <ReportView />;
}
