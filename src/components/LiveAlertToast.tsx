import React from 'react';
import { SecurityAlert } from '../types';
import { ShieldAlert, AlertTriangle, ArrowRight, CheckCircle2, X } from 'lucide-react';

interface LiveAlertToastProps {
  latestAlert: SecurityAlert | null;
  onInspect: (alert: SecurityAlert) => void;
  onMitigate: (alertId: string) => void;
  onDismiss: () => void;
}

export const LiveAlertToast: React.FC<LiveAlertToastProps> = ({
  latestAlert,
  onInspect,
  onMitigate,
  onDismiss
}) => {
  if (!latestAlert || latestAlert.status === 'MITIGATED') return null;

  return (
    <div className="bg-gradient-to-r from-rose-50 via-white to-rose-50 border-y sm:border sm:rounded-xl border-rose-300 p-4 shadow-sm backdrop-blur-md animate-slideDown">
      <div className="max-w-7xl mx-auto flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
        
        {/* Alert Icon & Heading */}
        <div className="flex items-start gap-3">
          <div className="p-2.5 rounded-xl bg-rose-100 text-rose-600 border border-rose-200 animate-pulse mt-0.5">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2 flex-wrap">
              <span className="px-2 py-0.5 rounded text-[10px] font-black uppercase tracking-wider bg-rose-600 text-white shadow-2xs">
                ACTIVE SECURITY ALERT
              </span>
              <span className="text-[11px] font-mono text-rose-700 font-bold">
                {latestAlert.timestamp}
              </span>
              <span className="text-[11px] font-mono px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 border border-slate-200">
                Src: {latestAlert.src_ip} → Dest: {latestAlert.dst_ip}:{latestAlert.target_port || 80}
              </span>
            </div>

            <h4 className="text-sm font-bold text-slate-900 mt-1 flex items-center gap-1.5">
              <span>{latestAlert.attack_type || "DDoS Attack Caused on Packet Flow"}</span>
              <span className="text-xs font-normal text-rose-700 font-mono">({latestAlert.packet_rate})</span>
            </h4>

            <p className="text-xs text-slate-600 line-clamp-1 mt-0.5 max-w-3xl">
              {latestAlert.cause_explanation}
            </p>
          </div>
        </div>

        {/* Action Controls */}
        <div className="flex items-center gap-2 self-end md:self-center shrink-0">
          <button
            onClick={() => onInspect(latestAlert)}
            className="px-3.5 py-1.5 rounded-lg bg-white hover:bg-slate-50 text-indigo-700 hover:text-indigo-800 text-xs font-semibold border border-indigo-200 flex items-center gap-1.5 transition-all shadow-2xs"
          >
            <span>Inspect Packet Cause</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>

          <button
            onClick={() => onMitigate(latestAlert.id)}
            className="px-3.5 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold flex items-center gap-1.5 transition-all shadow-xs"
          >
            <CheckCircle2 className="w-3.5 h-3.5" />
            <span>Deploy OpenFlow DROP</span>
          </button>

          <button
            onClick={onDismiss}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-600 hover:bg-slate-100 transition-colors"
            title="Dismiss notification"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

      </div>
    </div>
  );
};
