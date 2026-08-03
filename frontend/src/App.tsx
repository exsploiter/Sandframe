import React, { useState } from 'react';
import { Layout } from './components/Layout';
import { Login } from './pages/Login';
import { Dashboard } from './pages/Dashboard';
import { Submit } from './pages/Submit';
import { Jobs } from './pages/Jobs';
import { Reports } from './pages/Reports';
import { ReportDetail } from './pages/ReportDetail';
import { Heatmap } from './pages/Heatmap';
import { getAuthToken } from './api';

export const App: React.FC = () => {
  const [authenticated, setAuthenticated] = useState<boolean>(!!getAuthToken());
  const [activeTab, setActiveTab] = useState<string>('dashboard');
  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);

  if (!authenticated) {
    return <Login onSuccess={() => setAuthenticated(true)} />;
  }

  const handleNavigate = (tab: string, reportId?: string) => {
    setActiveTab(tab);
    if (reportId) {
      setSelectedReportId(reportId);
    } else {
      setSelectedReportId(null);
    }
  };

  return (
    <Layout activeTab={activeTab} onTabChange={(t) => handleNavigate(t)} onLogout={() => setAuthenticated(false)}>
      {selectedReportId ? (
        <ReportDetail reportId={selectedReportId} onBack={() => setSelectedReportId(null)} />
      ) : (
        <>
          {activeTab === 'dashboard' && <Dashboard onNavigate={handleNavigate} />}
          {activeTab === 'submit' && (
            <Submit
              onJobCreated={(jobId) => {
                setActiveTab('jobs');
              }}
            />
          )}
          {activeTab === 'jobs' && (
            <Jobs
              onSelectJob={(jobId) => {
                // If complete, open report
                handleNavigate('reports');
              }}
            />
          )}
          {activeTab === 'reports' && (
            <Reports
              onSelectReport={(reportId) => {
                setSelectedReportId(reportId);
              }}
            />
          )}
          {activeTab === 'heatmap' && <Heatmap />}
        </>
      )}
    </Layout>
  );
};

export default App;
