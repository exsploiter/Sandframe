import { useParams, Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Globe } from "lucide-react";
import { api } from "../lib/api";
import { ErrorBox, Spinner } from "../components/ui";
import { Header } from "../report/Header";
import { ReportView } from "../report/ReportView";

export default function SharedPage() {
  const { token } = useParams();
  const q = useQuery({ queryKey: ["shared", token], queryFn: () => api.shared(token!), enabled: !!token });

  if (q.isLoading) return <div className="flex justify-center py-24"><Spinner size={22} /></div>;
  if (q.error || !q.data?.report)
    return (
      <div className="mx-auto max-w-lg py-16">
        <ErrorBox>This report isn't shared, or its owner made it private again.</ErrorBox>
        <Link to="/" className="btn-ghost mt-4">Analyze your own sample</Link>
      </div>
    );

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-2 text-xs text-ink-3">
        <Globe size={13} className="text-accent" /> Public report, shared by its owner. Indicators are shown defanged where they could be clicked.
      </div>
      <Header analysis={q.data} shareToken={token} />
      <ReportView analysis={q.data} readOnly />
    </div>
  );
}
