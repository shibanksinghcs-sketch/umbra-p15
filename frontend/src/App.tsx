import { BrowserRouter, Route, Routes } from "react-router";
import { Layout } from "./components/Layout";
import { AlertDetailPage } from "./pages/AlertDetailPage";
import { AnalysisWorkspacePage } from "./pages/AnalysisWorkspacePage";
import { LiveDashboardPage } from "./pages/LiveDashboardPage";
import { PipelineHealthPage } from "./pages/PipelineHealthPage";
import { TrafficExplorerPage } from "./pages/TrafficExplorerPage";

export function App() {
  return (
    <BrowserRouter>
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
    </BrowserRouter>
  );
}

export default App;
