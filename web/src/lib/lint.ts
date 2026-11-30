"use client";

import { useEffect, useState } from "react";
import { post } from "./api";
import { useDebounced } from "./hooks";

/** One lint finding (POST /api/lint → api/app/detection.lint_issues). Errors mean the query will not run as written. */
export interface LintIssue { severity: "error" | "warning"; message: string; line: number | null; column: number | null }

/** Lint the query as the analyst types (debounced); the same server-side linter that checks generated queries. */
export function useLint(platform: string, body: string, enabled = true) {
  const debounced = useDebounced(body, 350);
  const [issues, setIssues] = useState<LintIssue[]>([]);
  const [checking, setChecking] = useState(false);
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    setChecking(true);
    post<{ issues: LintIssue[] }>("/api/lint", { platform, body: debounced })
      .then((r) => { if (live) setIssues(r.issues); })
      .catch(() => { if (live) setIssues([]); })
      .finally(() => { if (live) setChecking(false); });
    return () => { live = false; };
  }, [platform, debounced, enabled]);
  const pending = body !== debounced || checking;
  return { issues, errors: issues.filter((i) => i.severity === "error"), pending };
}
