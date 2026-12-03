import { dashboardConfig, loadDashboardEnv } from "./env.js";
import { buildServer } from "./server.js";

// Invalid settings stop the boot here, before anything listens. Nothing
// upstream is contacted at boot: a service that is down shows on the page.
const config = dashboardConfig(loadDashboardEnv());
const app = await buildServer({ config });

app.listen({ port: config.port, host: config.host }).then(
  () => console.log(`custos dashboard listening on ${config.publicOrigin}`),
  (err: unknown) => {
    app.log.error(err);
    process.exit(1);
  },
);
