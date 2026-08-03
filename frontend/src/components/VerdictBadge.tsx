import React from 'react';
import { AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';

interface VerdictBadgeProps {
  score: number;
  label?: 'benign' | 'suspicious' | 'malicious';
  size?: 'sm' | 'md' | 'lg';
}

export const VerdictBadge: React.FC<VerdictBadgeProps> = ({ score, label, size = 'md' }) => {
  const computedLabel = label || (score >= 70 ? 'malicious' : score >= 30 ? 'suspicious' : 'benign');

  const config = {
    malicious: {
      bg: 'bg-red-500/10 border-red-500/30 text-red-400',
      icon: ShieldAlert,
      text: 'Malicious',
    },
    suspicious: {
      bg: 'bg-amber-500/10 border-amber-500/30 text-amber-400',
      icon: AlertTriangle,
      text: 'Suspicious',
    },
    benign: {
      bg: 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400',
      icon: CheckCircle2,
      text: 'Benign',
    },
  }[computedLabel];

  const Icon = config.icon;

  const sizeClasses = {
    sm: 'px-2.5 py-1 text-xs gap-1.5',
    md: 'px-3 py-1.5 text-sm gap-2',
    lg: 'px-4 py-2 text-base gap-2.5 font-semibold',
  }[size];

  return (
    <div className={`inline-flex items-center rounded-full border ${config.bg} ${sizeClasses} transition-all`}>
      <Icon className={size === 'lg' ? 'w-5 h-5' : 'w-4 h-4'} />
      <span>{config.text}</span>
      <span className="opacity-60 font-mono">({score}/100)</span>
    </div>
  );
};
