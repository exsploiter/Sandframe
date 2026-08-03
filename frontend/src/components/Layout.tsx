import React from 'react';
import { Shield, UploadCloud, Cpu, FileText, Grid, LogOut, Terminal } from 'lucide-react';
import { getAuthToken, setAuthToken } from '../api';

interface LayoutProps {
  children: React.ReactNode;
  activeTab: string;
  onTabChange: (tab: string) => void;
  onLogout?: () => void;
}

export const Layout: React.FC<LayoutProps> = ({ children, activeTab, onTabChange, onLogout }) => {
  const navItems = [
    { id: 'dashboard', label: 'Overview', icon: Grid },
    { id: 'submit', label: 'New Analysis', icon: UploadCloud },
    { id: 'jobs', label: 'Job Queue', icon: Cpu },
    { id: 'reports', label: 'Reports', icon: FileText },
    { id: 'heatmap', label: 'ATT&CK Heatmap', icon: Shield },
  ];

  const handleLogout = () => {
    setAuthToken(null);
    if (onLogout) onLogout();
  };

  return (
    <div className="flex h-screen bg-[#0b0f19] text-slate-100 overflow-hidden">
      {/* Sidebar */}
      <aside className="w-64 bg-[#0f1523] border-r border-slate-800/80 flex flex-col justify-between shrink-0">
        <div>
          {/* Logo Brand */}
          <div className="p-6 border-b border-slate-800/60 flex items-center space-x-3">
            <div className="p-2 bg-gradient-to-tr from-indigo-600 to-indigo-400 rounded-xl shadow-lg shadow-indigo-500/20 text-white">
              <Shield className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-tight text-white font-mono">SANDFRAME</h1>
              <p className="text-[10px] text-indigo-400 tracking-wider font-semibold uppercase">Malware Sandbox</p>
            </div>
          </div>

          {/* Navigation Links */}
          <nav className="p-4 space-y-1.5">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => onTabChange(item.id)}
                  className={`w-full flex items-center space-x-3 px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all ${
                    isActive
                      ? 'bg-gradient-to-r from-indigo-600 to-indigo-500 text-white shadow-md shadow-indigo-500/20'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
                  }`}
                >
                  <Icon className={`w-4 h-4 ${isActive ? 'text-white' : 'text-slate-400'}`} />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        {/* Footer info & Logout */}
        <div className="p-4 border-t border-slate-800/60 space-y-3">
          <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800 text-xs text-slate-400 space-y-1">
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span>Engine Status</span>
              <span className="flex items-center gap-1 text-emerald-400 font-semibold">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" /> Active
              </span>
            </div>
            <p className="text-[10px] text-slate-500">Self-Hosted VM Isolation</p>
          </div>

          {getAuthToken() && (
            <button
              onClick={handleLogout}
              className="w-full flex items-center justify-center space-x-2 px-3 py-2 rounded-lg text-xs font-medium text-slate-400 hover:text-red-400 hover:bg-red-500/10 transition-colors"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign Out</span>
            </button>
          )}
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 flex flex-col min-w-0 overflow-y-auto">
        {/* Top Header */}
        <header className="h-16 border-b border-slate-800/80 bg-[#0f1523]/60 backdrop-blur-md px-8 flex items-center justify-between sticky top-0 z-10">
          <div className="flex items-center space-x-3">
            <Terminal className="w-4 h-4 text-indigo-400" />
            <span className="text-xs font-mono text-slate-400">
              Sandframe Defense Engine v1.0 • Isolated Sandbox Network
            </span>
          </div>
          <div className="flex items-center space-x-3">
            <span className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-medium bg-slate-800 border border-slate-700 text-slate-300">
              Single-Operator Deployment
            </span>
          </div>
        </header>

        {/* Dynamic Page Content */}
        <div className="p-8 max-w-7xl w-full mx-auto space-y-8 flex-1">{children}</div>
      </main>
    </div>
  );
};
