import React from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2, Info, ShieldAlert, XCircle } from 'lucide-react';

export function SeverityIndicator({ severity }: { severity: string }) {
  const map: Record<string, { color: string; Icon: React.ComponentType<{ className?: string }> }> = {
    Critical: { color: 'text-red-400', Icon: AlertOctagon },
    High: { color: 'text-orange-400', Icon: ShieldAlert },
    Medium: { color: 'text-amber-400', Icon: AlertTriangle },
    Low: { color: 'text-blue-400', Icon: Info },
    Informational: { color: 'text-slate-400', Icon: Info },
  };
  const cfg = map[severity] ?? map.Informational;
  const Icon = cfg.Icon;

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${cfg.color}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" />
      <span>{severity}</span>
    </span>
  );
}

export function StatusIndicator({ status }: { status: string }) {
  const map: Record<string, { color: string; Icon: React.ComponentType<{ className?: string }> }> = {
    Remediated: { color: 'text-emerald-400', Icon: CheckCircle2 },
    Completed: { color: 'text-emerald-400', Icon: CheckCircle2 },
    Active: { color: 'text-emerald-400', Icon: CheckCircle2 },
    Confirmed: { color: 'text-orange-400', Icon: ShieldAlert },
    'In Progress': { color: 'text-blue-400', Icon: Info },
    Running: { color: 'text-blue-400', Icon: Info },
    New: { color: 'text-slate-200', Icon: Info },
    'False Positive': { color: 'text-slate-400', Icon: XCircle },
    'Accepted Risk': { color: 'text-amber-400', Icon: AlertTriangle },
    Failed: { color: 'text-red-400', Icon: XCircle },
    Cancelled: { color: 'text-amber-400', Icon: XCircle },
  };
  const cfg = map[status] ?? { color: 'text-slate-300', Icon: Info };
  const Icon = cfg.Icon;

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${cfg.color}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" />
      <span>{status}</span>
    </span>
  );
}
