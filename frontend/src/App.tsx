import { lazy, Suspense } from "react";
import { BrowserRouter, Route, Routes } from "react-router";
import { Layout } from "./components/Layout";
import { SkeletonPanel } from "./components/Skeleton";
import { ToastProvider } from "./components/Toast";
import { SessionProvider } from "./context/SessionContext";

const LiveDashboardPage = lazy(() =>
  import("./pages/LiveDashboardPage").then((m) => ({ default: m.LiveDashboardPage }))
);
const AlertDetailPage = lazy(() =>
  import("./pages/AlertDetailPage").then((m) => ({ default: m.AlertDetailPage }))
);
const TrafficExplorerPage = lazy(() =>
  import("./pages/TrafficExplorerPage").then((m) => ({ default: m.TrafficExplorerPage }))
);
const AnalysisWorkspacePage = lazy(() =>
  import("./pages/AnalysisWorkspacePage").then((m) => ({ default: m.AnalysisWorkspacePage }))
);
const PipelineHealthPage = lazy(() =>
  import("./pages/PipelineHealthPage").then((m) => ({ default: m.PipelineHealthPage }))
);

function RouteFallback() {
  return (
    <div className="space-y-4">
      <SkeletonPanel heightClass="h-32" />
      <SkeletonPanel heightClass="h-64" />
    </div>
  );
}

export function App() {
  return (
    <ToastProvider>
      <SessionProvider>
        <BrowserRouter>
          <Suspense fallback={<RouteFallback />}>
            <Routes>
              <Route element={<Layout />}>
                <Route index element={<LiveDashboardPage />} />
                <Route path="alerts" element={<AlertDetailPage />} />
                <Route path="alerts/:id" element={<AlertDetailPage />} />
                <Route path="traffic" element={<TrafficExplorerPage />} />
                <Route path="analysis" element={<AnalysisWorkspacePage />} />
                <Route path="health" element={<PipelineHealthPage />} />
              </Route>
            </Routes>
          </Suspense>
        </BrowserRouter>
      </SessionProvider>
    </ToastProvider>
  );
}

export default App;
