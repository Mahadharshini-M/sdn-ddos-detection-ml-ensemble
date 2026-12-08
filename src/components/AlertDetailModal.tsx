import React, { useState } from 'react';
import { SecurityAlert } from '../types';
import { ShieldAlert, X, AlertTriangle, Cpu, Terminal, ArrowRight, CheckCircle, Flame, Sparkles, Loader2, Radio, UserCheck } from 'lucide-react';

interface AlertDetailModalProps {
  alert: SecurityAlert | null;
  onClose: () => void;
  onMitigate: (alertId: string) => void;
  onAcknowledge: (alertId: string) => void;
}

export const AlertDetailModal: React.FC<AlertDetailModalProps> = ({
  alert,
  onClose,
  onMitigate,
  onAcknowledge
}) => {
  const [aiLoading, setAiLoading] = useState(false);
  const [aiExplanation, setAiExplanation] = useState<string | null>(null);
  const [aiDetails, setAiDetails] = useState<any | null>(null);

  if (!alert) return null;

  const isCritical = alert.severity === 'CRITICAL';
  const isMitigated = alert.status === 'MITIGATED';

  const handleRequestAiExplanation = async () => {
    setAiLoading(true);
    try {
      const res = await fetch('/api/ai/explain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          prediction: alert.attack_type || "DDoS",
          ensemble_probability: alert.ensemble_probability || 0.98,
          packet_rate: parseFloat(alert.packet_rate) || 437.2,
          byte_rate: alert.byte_rate || 52400,
          protocol: alert.protocol,
          alert
        })
      });
      const data = await res.json();
      setAiExplanation(data.explanation || "AI explanation unavailable.");
      setAiDetails(data);
    } catch (e) {
      setAiExplanation("AI explanation unavailable.");
      setAiDetails(null);
    } finally {
      setAiLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/50 backdrop-blur-xs animate-fadeIn">
      <div 
        className="relative w-full max-w-2xl bg-white border border-slate-200 rounded-2xl shadow-xl overflow-hidden flex flex-col max-h-[90vh]"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Modal Header */}
        <div className={`p-5 border-b flex items-start justify-between gap-4 ${
          isMitigated
            ? 'bg-emerald-50/80 border-emerald-200'
            : isCritical 
              ? 'bg-rose-50/80 border-rose-200' 
              : 'bg-amber-50/80 border-amber-200'
        }`}>
          <div className="flex items-start gap-3">
            <div className={`p-2.5 rounded-xl border ${
              isMitigated
                ? 'bg-emerald-100 text-emerald-600 border-emerald-200'
                : isCritical
                  ? 'bg-rose-100 text-rose-600 border-rose-200 animate-pulse'
                  : 'bg-amber-100 text-amber-600 border-amber-200'
            }`}>
              {isMitigated ? <CheckCircle className="w-6 h-6" /> : <ShieldAlert className="w-6 h-6" />}
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider border ${
                  isMitigated
                    ? 'bg-emerald-100 text-emerald-700 border-emerald-200'
                    : isCritical
                      ? 'bg-rose-100 text-rose-700 border-rose-200'
                      : 'bg-amber-100 text-amber-700 border-amber-200'
                }`}>
                  {alert.status} • {alert.severity} SEVERITY
                </span>
                <span className="text-xs text-slate-500 font-mono">
                  Timestamp: {alert.timestamp}
                </span>
              </div>
              <h2 className="text-lg font-bold text-slate-900 mt-1">
                {alert.attack_type || "DDoS Attack Vector Detected"}
              </h2>
              <p className="text-xs text-slate-600">
                {alert.attack_category || "Network Flooding Anomaly"}
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-600 hover:bg-slate-100 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Scrollable Body */}
        <div className="p-6 space-y-5 overflow-y-auto font-sans text-xs text-slate-700">
          
          {/* Primary Cause Box */}
          <div className="bg-rose-50/70 border border-rose-200 rounded-xl p-4 space-y-2">
            <div className="flex items-center gap-2 text-rose-700 font-semibold text-xs">
              <Flame className="w-4 h-4" />
              <span>Packet Anomaly & Exploit Mechanism (Root Cause)</span>
            </div>
            <p className="text-slate-800 leading-relaxed text-xs">
              {alert.cause_explanation}
            </p>
          </div>

          {/* Alert Routing & Delivery Recipients */}
          <div className="bg-slate-50 border border-slate-200 rounded-xl p-3.5 space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-xs text-slate-800 flex items-center gap-1.5">
                <Radio className="w-3.5 h-3.5 text-indigo-600" />
                <span>Alert Recipients & Delivery Route</span>
              </span>
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-indigo-100 text-indigo-700 font-bold border border-indigo-200">
                SDN Admin & Controller Only
              </span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
              <div className="bg-white p-2.5 rounded-lg border border-slate-200 space-y-0.5">
                <div className="text-[10px] text-slate-500 font-semibold uppercase flex items-center gap-1">
                  <UserCheck className="w-3 h-3 text-indigo-600" />
                  Primary Recipient
                </div>
                <div className="font-bold text-slate-900">SDN Admin Dashboard</div>
                <p className="text-[10px] text-slate-500 leading-normal">
                  Dispatched via live stream to network security operator console.
                </p>
              </div>
              <div className="bg-white p-2.5 rounded-lg border border-slate-200 space-y-0.5">
                <div className="text-[10px] text-slate-500 font-semibold uppercase flex items-center gap-1">
                  <Terminal className="w-3 h-3 text-purple-600" />
                  Control Plane Recipient
                </div>
                <div className="font-bold text-slate-900">Ryu SDN Controller</div>
                <p className="text-[10px] text-slate-500 leading-normal">
                  {isMitigated 
                    ? "✓ OpenFlow 1.3 OFPFlowMod DROP delivered & active on Switch s1."
                    : "Target for OpenFlow 1.3 OFPFlowMod DROP rule injection."}
                </p>
              </div>
            </div>
          </div>

          {/* Packet Fingerprint & Metrics Grid */}
          <div>
            <h3 className="font-semibold text-xs text-slate-800 mb-2.5 flex items-center gap-1.5">
              <Cpu className="w-4 h-4 text-indigo-600" />
              <span>Packet Telemetry & Flow Signature</span>
            </h3>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 font-mono text-xs">
              <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                <span className="block text-[10px] text-slate-500 font-sans">Source IP</span>
                <span className="font-bold text-slate-900">{alert.src_ip}</span>
              </div>

              <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                <span className="block text-[10px] text-slate-500 font-sans">Target IP / Port</span>
                <span className="font-bold text-slate-900">{alert.dst_ip}:{alert.target_port ?? 80}</span>
              </div>

              <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                <span className="block text-[10px] text-slate-500 font-sans">Packet Rate</span>
                <span className="font-bold text-rose-600">{alert.packet_rate}</span>
              </div>

              <div className="bg-slate-50 p-3 rounded-lg border border-slate-200">
                <span className="block text-[10px] text-slate-500 font-sans">Avg Packet Size</span>
                <span className="font-bold text-slate-800">{alert.avg_packet_size ? `${alert.avg_packet_size} B` : "88 B"}</span>
              </div>
            </div>
            {alert.packet_fingerprint && (
              <div className="mt-2 px-3 py-2 rounded-lg bg-indigo-50 border border-indigo-200 font-mono text-[11px] text-indigo-800">
                {alert.packet_fingerprint}
              </div>
            )}
          </div>

          {/* OpenFlow 1.3 Automated Switch Mitigation Rule */}
          <div className="bg-slate-50 border border-slate-200 rounded-xl p-4 space-y-2">
            <div className="flex items-center gap-2 text-indigo-700 font-semibold text-xs">
              <Terminal className="w-4 h-4 text-indigo-600" />
              <span>SDN OpenFlow 1.3 Controller Mitigation Action</span>
            </div>
            <p className="font-mono text-[11px] text-slate-800 leading-relaxed bg-white p-2.5 rounded-lg border border-slate-200">
              {alert.mitigation_action || "OpenFlow 1.3 OFPFlowMod DROP command executed on Switch flow table."}
            </p>
          </div>

          {/* Machine Learning Confidence & Model Probabilities */}
          <div className="space-y-2">
            <div className="flex items-center justify-between p-3 rounded-lg bg-slate-50 border border-slate-200 text-xs">
              <div className="text-slate-600">
                Detector: <span className="text-slate-900 font-semibold">Weighted Soft Voting Ensemble (RF 40%, DT 30%, KNN 30%)</span>
              </div>
              <div className="font-mono font-bold text-indigo-700">
                Confidence: {alert.confidence}
              </div>
            </div>

            {/* Individual Model Probabilities */}
            <div className="grid grid-cols-4 gap-2 text-center text-xs font-mono">
              <div className="bg-slate-50 p-2 rounded-lg border border-slate-200">
                <span className="block text-[10px] text-slate-500 font-sans">DT (30%)</span>
                <span className="font-bold text-slate-800">
                  {alert.dt_probability !== undefined ? `${(alert.dt_probability * 100).toFixed(1)}%` : "99.0%"}
                </span>
              </div>
              <div className="bg-slate-50 p-2 rounded-lg border border-slate-200">
                <span className="block text-[10px] text-slate-500 font-sans">RF (40%)</span>
                <span className="font-bold text-slate-800">
                  {alert.rf_probability !== undefined ? `${(alert.rf_probability * 100).toFixed(1)}%` : "100.0%"}
                </span>
              </div>
              <div className="bg-slate-50 p-2 rounded-lg border border-slate-200">
                <span className="block text-[10px] text-slate-500 font-sans">KNN (30%)</span>
                <span className="font-bold text-slate-800">
                  {alert.knn_probability !== undefined ? `${(alert.knn_probability * 100).toFixed(1)}%` : "98.0%"}
                </span>
              </div>
              <div className="bg-indigo-50/80 p-2 rounded-lg border border-indigo-200">
                <span className="block text-[10px] text-indigo-700 font-sans font-semibold">Ensemble</span>
                <span className="font-bold text-indigo-900">
                  {alert.ensemble_probability !== undefined ? `${(alert.ensemble_probability * 100).toFixed(1)}%` : alert.confidence}
                </span>
              </div>
            </div>
          </div>

          {/* Gemini AI Security Analyst Explanation (Auxiliary Layer) */}
          <div className="bg-gradient-to-br from-indigo-50/70 to-slate-50 border border-indigo-200 rounded-xl p-4 space-y-2.5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-indigo-800 font-semibold text-xs">
                <Sparkles className="w-4 h-4 text-indigo-600" />
                <span>AI Security Analyst Root-Cause Assessment (Gemini)</span>
              </div>
              {!aiExplanation && (
                <button
                  onClick={handleRequestAiExplanation}
                  disabled={aiLoading}
                  className="px-2.5 py-1 rounded bg-indigo-600 hover:bg-indigo-700 text-white font-medium text-[11px] flex items-center gap-1.5 transition-colors disabled:opacity-50"
                >
                  {aiLoading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Sparkles className="w-3.5 h-3.5" />}
                  <span>{aiLoading ? "Analyzing..." : "Generate AI Explanation"}</span>
                </button>
              )}
            </div>
            {aiExplanation ? (
              <div className="bg-white p-3 rounded-lg border border-indigo-100 text-slate-800 text-xs leading-relaxed space-y-2">
                <p className="font-sans whitespace-pre-line">{aiExplanation}</p>
                {aiDetails?.security_analyst_summary && aiDetails.security_analyst_summary !== "AI explanation unavailable." && (
                  <div className="pt-2 border-t border-slate-100 grid grid-cols-1 gap-1.5 text-[11px]">
                    <div>
                      <span className="font-semibold text-slate-700">Analyst Summary: </span>
                      <span className="text-slate-600">{aiDetails.security_analyst_summary}</span>
                    </div>
                    {aiDetails?.possible_reason && aiDetails.possible_reason !== "AI explanation unavailable." && (
                      <div>
                        <span className="font-semibold text-slate-700">Possible Reason: </span>
                        <span className="text-slate-600">{aiDetails.possible_reason}</span>
                      </div>
                    )}
                    {aiDetails?.suggested_response && aiDetails.suggested_response !== "AI explanation unavailable." && (
                      <div>
                        <span className="font-semibold text-slate-700">Suggested Response: </span>
                        <span className="text-slate-600">{aiDetails.suggested_response}</span>
                      </div>
                    )}
                  </div>
                )}
                <div className="text-[10px] text-slate-400 pt-1 border-t border-slate-100 flex items-center justify-between">
                  <span>Note: Gemini provides qualitative explanation only. Attack classification was performed independently by the DT+RF+KNN ensemble.</span>
                </div>
              </div>
            ) : (
              <p className="text-[11px] text-slate-500 italic">
                Click above to generate an auxiliary LLM explanation of the attack vector, exploit mechanism, and mitigation.
              </p>
            )}
          </div>

        </div>

        {/* Modal Footer Actions */}
        <div className="p-4 border-t border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-3">
          <button
            onClick={() => onAcknowledge(alert.id)}
            className="px-4 py-2 rounded-lg bg-white hover:bg-slate-100 text-slate-700 font-semibold text-xs border border-slate-300 transition-all shadow-2xs"
          >
            Mark as Acknowledged
          </button>

          <div className="flex items-center gap-2">
            <button
              onClick={onClose}
              className="px-4 py-2 rounded-lg bg-slate-200 hover:bg-slate-300 text-slate-700 font-semibold text-xs transition-all"
            >
              Close
            </button>
            {!isMitigated && (
              <button
                onClick={() => onMitigate(alert.id)}
                className="px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-semibold text-xs flex items-center gap-1.5 transition-all shadow-xs"
              >
                <CheckCircle className="w-4 h-4" />
                <span>Deploy OpenFlow 1.3 DROP Rule</span>
              </button>
            )}
          </div>
        </div>

      </div>
    </div>
  );
};
