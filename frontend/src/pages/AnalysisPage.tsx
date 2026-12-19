import { useParams, Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, ApiError } from "../lib/api";
import { useAnalysisDriver } from "../lib/driver";
import { ErrorBox, Spinner } from "../components/ui";
import { Header } from "../report/Header";
import { Pipeline } from "../report/Pipeline";
import { ReportView } from "../report/ReportView";

export default function AnalysisPage() {
  const { id } = useParams();
  const q = useQuery({
    queryKey: ["analysis", id],
    queryFn: () => api.get(id!),
    enabled: !!id,
    // Realtime updates normally refresh this; polling is the fallback.
    refetchInterval: (query) => {
      const s = query.state.data?.status;
      return s === "complete" || s === "failed" ? false : 5000;
    },
  });
  const a = q.data;
  const active = !!a && (a.status === "queued" || a.status === "running");
  const { phases, error } = useAnalysisDriver(id, active);

  if (q.isLoading) return <div className="flex justify-center py-24"><Spinner size={22} /></div>;
  if (q.error || !a) {
    const notFound = q.error instanceof ApiError && q.error.status === 404;
    return (
      <div className="mx-auto max-w-lg py-16">
        <ErrorBox>{notFound ? "This analysis doesn't exist or belongs to another session." : (q.error as Error)?.message ?? "Could not load the analysis."}</ErrorBox>
        <Link to="/" className="btn-ghost mt-4">Start a new analysis</Link>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <Header analysis={a} />
      {a.status === "failed" && <ErrorBox>The analysis failed: {a.error ?? "unknown error"}. Partial results are shown where available.</ErrorBox>}
      {error && active && <ErrorBox>Lost contact with the worker ({error}). The server will finish the analysis; this page refreshes when it does.</ErrorBox>}
      {active && <Pipeline analysis={a} phases={phases} />}
      {a.report ? (
        <ReportView analysis={a} />
      ) : (
        !active && a.status !== "failed" && <div className="card-pad text-sm text-ink-3">No report yet.</div>
      )}
    </div>
  );
}
