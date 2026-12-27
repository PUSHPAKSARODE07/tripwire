// Railway project definition. Replace the two placeholders, then run `railway config plan` and `railway config apply`.
// The same settings can be entered by hand in the dashboard: see DEPLOYMENT.md.
import { defineRailway, github, postgres, preserve, project, service } from "railway/iac";

const REPOSITORY = "YOUR-GITHUB-NAME/tripwire";
const FRONTEND = "https://YOUR-PROJECT.pages.dev";

export default defineRailway(() => {
  const db = postgres("postgres");
  const api = service("tripwire-api", {
    source: github(REPOSITORY, { branch: "main", rootDirectory: "backend" }),
    preDeploy: "sh -c 'alembic upgrade head && python -m scripts.seed'",
    healthcheck: "/health/ready",
    healthcheckTimeout: 120,
    env: {
      ENVIRONMENT: "production",
      DATABASE_URL: db.env.DATABASE_URL,
      CORS_ORIGINS: FRONTEND,
      CLIENT_IP_HEADER: "X-Real-IP",
      AUDIT_HMAC_KEY: { generator: "${{secret(64)}}", isSealed: true },
      // Set these in the dashboard before the first deployment.
      SEED_ADMIN_PASSWORD: preserve(),
      SEED_ANALYST_PASSWORD: preserve(),
      SEED_REVIEWER_PASSWORD: preserve(),
      SEED_VIEWER_PASSWORD: preserve(),
    },
  });
  return project("tripwire", { resources: [db, api] });
});
