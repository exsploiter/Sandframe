import { StrictMode, lazy, Suspense } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, RouterProvider } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "./index.css";
import Layout from "./components/Layout";
import { SessionProvider } from "./lib/session";
import Submit from "./pages/Submit";
import { Spinner } from "./components/ui";

const AnalysisPage = lazy(() => import("./pages/AnalysisPage"));
const SharedPage = lazy(() => import("./pages/SharedPage"));
const HistoryPage = lazy(() => import("./pages/HistoryPage"));
const Dashboard = lazy(() => import("./pages/Dashboard"));
const SettingsPage = lazy(() => import("./pages/SettingsPage"));
const ComparePage = lazy(() => import("./pages/ComparePage"));

const qc = new QueryClient({ defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false } } });

const wrap = (el: React.ReactNode) => (
  <Suspense fallback={<div className="flex justify-center py-24"><Spinner size={22} /></div>}>{el}</Suspense>
);

const router = createBrowserRouter([
  {
    element: <Layout />,
    children: [
      { path: "/", element: <Submit /> },
      { path: "/a/:id", element: wrap(<AnalysisPage />) },
      { path: "/s/:token", element: wrap(<SharedPage />) },
      { path: "/history", element: wrap(<HistoryPage />) },
      { path: "/dashboard", element: wrap(<Dashboard />) },
      { path: "/compare", element: wrap(<ComparePage />) },
      { path: "/settings", element: wrap(<SettingsPage />) },
      { path: "*", element: <div className="py-24 text-center text-ink-3">Page not found.</div> },
    ],
  },
]);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={qc}>
      <SessionProvider>
        <RouterProvider router={router} />
      </SessionProvider>
    </QueryClientProvider>
  </StrictMode>,
);
