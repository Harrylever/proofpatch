import { defineRailway, github, postgres, project, service } from "railway/iac";

export default defineRailway(() => {
  const frontend = service("frontend", {
    source: github("Harrylever/proofpatch", { branch: "main", checkSuites: true, rootDirectory: "/frontend" }),
    build: { buildEnvironment: "V3", builder: "RAILPACK" },
    replicas: { "asia-southeast1-eqsg3a": 1 },
    cdn: { enabled: true },
  });

  // PR Guard state: installations, guarded exploits, check results (docs/superpowers/specs/2026-12-21-pr-guard-design.md).
  // The worker reads its private DATABASE_URL in the deploy workflow; no service variables are managed here.
  const guardDb = postgres("guard-db");

  return project("proofpatch", {
    variables: { managed: false },
    resources: [frontend, guardDb],
  });
});
