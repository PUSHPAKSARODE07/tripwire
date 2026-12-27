import { Component, lazy, Suspense, type ReactNode } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { Shell } from "./components/Shell";
import { Button, Empty, Loading } from "./components/ui";
import { RealtimeProvider } from "./lib/realtime";
import { useSession } from "./lib/session";
import { Login } from "./pages/Login";

const Overview = lazy(() => import("./pages/Overview"));
const Runs = lazy(() => import("./pages/Runs"));
const RunDetails = lazy(() => import("./pages/RunDetails"));
const Inspector = lazy(() => import("./pages/Inspector"));
const Firewall = lazy(() => import("./pages/Firewall"));
const Policies = lazy(() => import("./pages/Policies"));
const Approvals = lazy(() => import("./pages/Approvals"));
const FinancialLab = lazy(() => import("./pages/FinancialLab"));
const AttackLab = lazy(() => import("./pages/AttackLab"));
const ReplayCenter = lazy(() => import("./pages/ReplayCenter"));
const Analytics = lazy(() => import("./pages/Analytics"));
const AuditLogs = lazy(() => import("./pages/AuditLogs"));
const Settings = lazy(() => import("./pages/Settings"));

class Boundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <Empty title="This page stopped working">
        <p>Reload to try again. Nothing on the server was changed.</p>
        <Button className="mt-4" onClick={() => location.reload()}>
          Reload
        </Button>
      </Empty>
    );
  }
}

export function App() {
  const { user } = useSession();
  if (!user) return <Login />;
  return (
    <RealtimeProvider>
      <Shell>
        <Boundary>
          <Suspense fallback={<Loading />}>
            <Routes>
              <Route path="/" element={<Overview />} />
              <Route path="/runs" element={<Runs />} />
              <Route path="/runs/:id" element={<RunDetails />} />
              <Route path="/inspector" element={<Inspector />} />
              <Route path="/firewall" element={<Firewall />} />
              <Route path="/policies" element={<Policies />} />
              <Route path="/approvals" element={<Approvals />} />
              <Route path="/finance" element={<FinancialLab />} />
              <Route path="/attack-lab" element={<AttackLab />} />
              <Route path="/replay" element={<ReplayCenter />} />
              <Route path="/replay/:id" element={<ReplayCenter />} />
              <Route path="/analytics" element={<Analytics />} />
              <Route path="/audit" element={<AuditLogs />} />
              <Route path="/settings" element={<Settings />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </Suspense>
        </Boundary>
      </Shell>
    </RealtimeProvider>
  );
}
