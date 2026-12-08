import React, { useState, useEffect, useCallback } from 'react';
import { SdnTopologyView } from './components/SdnTopologyView';
import { ModelEvaluationView } from './components/ModelEvaluationView';
import { FeatureImportanceView } from './components/FeatureImportanceView';
import { LiveDetectionDashboard } from './components/LiveDetectionDashboard';
import { AlertDetailModal } from './components/AlertDetailModal';
import { LiveAlertToast } from './components/LiveAlertToast';
import { INITIAL_METRICS, INITIAL_FEATURE_IMPORTANCE, DATASETS_METADATA } from './data';
import { LiveFlowItem, SecurityAlert } from './types';
import { buildSecurityAlert, diagnosePacketAttack } from './diagnostics';
import { Shield, Activity, BarChart2, Sliders, Database, Bell, Radio } from 'lucide-react';

export default function App() {
  const [activeTab, setActiveTab] = useState<'overview' | 'models' | 'features'>('overview');
  const [activeDataset, setActiveDataset] = useState<string>('cic_ddos2019');
  const [trafficMode, setTrafficMode] = useState<'normal' | 'ddos' | 'mixed'>('mixed');
  const [selectedModel, setSelectedModel] = useState<string>('Voting Ensemble');
  const [normalCount, setNormalCount] = useState<number>(185);
  const [ddosCount, setDdosCount] = useState<number>(215);

  const [flows, setFlows] = useState<LiveFlowItem[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([
    {
      id: "alert-init-1",
      timestamp: "10:35:12",
      src_ip: "10.0.0.2",
      dst_ip: "10.0.0.3",
      protocol: "TCP",
      target_port: 80,
      packet_rate: "640.2 pkts/s",
      avg_packet_size: 68.0,
      confidence: "100%",
      severity: "CRITICAL",
      attack_type: "TCP SYN Flood Attack (Neptune)",
      attack_category: "Protocol Exploitation & Volumetric",
      cause_explanation: "High-frequency TCP connection requests detected without completing handshake. The attacker is flooding port 80 with 640.2 pkts/s of minimal 68-byte SYN packets to exhaust the TCP half-open backlog connection queue and SDN switch flow table.",
      packet_fingerprint: "Proto: TCP | DstPort: 80 | Rate: 640.2 pkts/s | AvgSize: 68.0 B | Payload: TCP SYN",
      mitigation_action: "OpenFlow 1.3 OFPFlowMod DROP command installed on Switch s1 with Priority 65535 [Match: nw_src=10.0.0.2, nw_dst=10.0.0.3, nw_proto=6, tp_dst=80] hard_timeout=120s.",
      status: "ACTIVE",
      recipients: ["SDN Admin Dashboard", "Ryu SDN Controller"],
      delivery_channel: "Live SSE/REST & OpenFlow 1.3 Southbound",
      dispatched_to_ryu: false
    },
    {
      id: "alert-init-2",
      timestamp: "10:34:45",
      src_ip: "10.0.0.2",
      dst_ip: "10.0.0.3",
      protocol: "UDP",
      target_port: 53,
      packet_rate: "780.0 pkts/s",
      avg_packet_size: 512.0,
      confidence: "99.8%",
      severity: "CRITICAL",
      attack_type: "UDP DNS Amplification Flood",
      attack_category: "Reflection & Amplification",
      cause_explanation: "Volumetric UDP packet flood exploiting open recursive DNS resolvers on port 53. Spoofed requests generated 780.0 pkts/s leveraging EDNS0 large record responses to amplify payload volume by 54x, saturating link bandwidth.",
      packet_fingerprint: "Proto: UDP | DstPort: 53 | Rate: 780.0 pkts/s | AvgSize: 512.0 B | Amplification: 54x",
      mitigation_action: "OpenFlow 1.3 OFPMeterMod rate-limiter applied to Port 53 + OFPFlowMod temporary DROP rule deployed on Switch s1.",
      status: "MITIGATED",
      recipients: ["SDN Admin Dashboard", "Ryu SDN Controller"],
      delivery_channel: "Live SSE/REST & OpenFlow 1.3 Southbound",
      dispatched_to_ryu: true
    },
    {
      id: "alert-init-3",
      timestamp: "10:33:18",
      src_ip: "10.0.0.9",
      dst_ip: "10.0.0.3",
      protocol: "UDP",
      target_port: 389,
      packet_rate: "820.0 pkts/s",
      avg_packet_size: 850.0,
      confidence: "99.5%",
      severity: "CRITICAL",
      attack_type: "UDP LDAP Reflection Flood (DrDoS)",
      attack_category: "Reflection & Amplification",
      cause_explanation: "Connectionless LDAP (CLDAP) reflection flood targeting port 389. Attackers sent spoofed searchRequest queries eliciting massive rootDSE search responses, generating 697 KB/s inbound link saturation.",
      packet_fingerprint: "Proto: UDP | DstPort: 389 | Rate: 820.0 pkts/s | AvgSize: 850.0 B | Amplification: 70x",
      mitigation_action: "OpenFlow 1.3 OFPFlowMod DROP applied to ingress port 2 for UDP destination port 389.",
      status: "ACTIVE",
      recipients: ["SDN Admin Dashboard", "Ryu SDN Controller"],
      delivery_channel: "Live SSE/REST & OpenFlow 1.3 Southbound",
      dispatched_to_ryu: false
    },
    {
      id: "alert-init-4",
      timestamp: "10:31:50",
      src_ip: "10.0.0.11",
      dst_ip: "10.0.0.3",
      protocol: "ICMP",
      target_port: 0,
      packet_rate: "890.0 pkts/s",
      avg_packet_size: 84.0,
      confidence: "99.9%",
      severity: "HIGH",
      attack_type: "ICMP Echo Volumetric Flood (Smurf Attack)",
      attack_category: "Volumetric Control Protocol Flood",
      cause_explanation: "Continuous high-rate ICMP Echo Request barrage (890 pkts/s) targeting host 10.0.0.3 to overwhelm kernel network stack interrupts and switch buffer queues.",
      packet_fingerprint: "Proto: ICMP | Type: Echo-Request | Rate: 890.0 pkts/s | AvgSize: 84.0 B",
      mitigation_action: "OpenFlow 1.3 flow rule installed to throttle ICMP traffic to 5 pkts/s via OFPMeterMod.",
      status: "MITIGATED",
      recipients: ["SDN Admin Dashboard", "Ryu SDN Controller"],
      delivery_channel: "Live SSE/REST & OpenFlow 1.3 Southbound",
      dispatched_to_ryu: true
    },
    {
      id: "alert-init-5",
      timestamp: "10:29:04",
      src_ip: "10.0.0.14",
      dst_ip: "10.0.0.3",
      protocol: "TCP",
      target_port: 80,
      packet_rate: "220.0 pkts/s",
      avg_packet_size: 450.0,
      confidence: "98.4%",
      severity: "HIGH",
      attack_type: "HTTP Layer-7 Volumetric Flood (Slowloris/GET Flood)",
      attack_category: "Application Layer DoS",
      cause_explanation: "Layer-7 application-level flood detected targeting web application port 80. Flow contains anomalous request bursts designed to consume web server worker threads.",
      packet_fingerprint: "Proto: TCP | DstPort: 80 | Rate: 220.0 pkts/s | AvgSize: 450.0 B",
      mitigation_action: "SDN Controller installed rate-limit flow mod on switch table and flagged connection for reverse-proxy verification.",
      status: "ACTIVE",
      recipients: ["SDN Admin Dashboard", "Ryu SDN Controller"],
      delivery_channel: "Live SSE/REST & OpenFlow 1.3 Southbound",
      dispatched_to_ryu: false
    }
  ]);

  // Alert Modal & Toast State
  const [selectedAlertForModal, setSelectedAlertForModal] = useState<SecurityAlert | null>(null);
  const [latestActiveAlert, setLatestActiveAlert] = useState<SecurityAlert | null>(alerts[0]);
  const [toastDismissed, setToastDismissed] = useState<boolean>(false);
  const [isRyuLive, setIsRyuLive] = useState<boolean>(false);
  const [dataOrigin, setDataOrigin] = useState<string>("SIMULATED");

  // Synchronize with backend API for live flow statistics and alert stream
  useEffect(() => {
    const fetchLiveStats = async () => {
      try {
        const res = await fetch('/api/flows/live');
        if (!res.ok) throw new Error('Backend offline');
        const data = await res.json();
        
        if (data && Array.isArray(data.flows)) {
          setFlows(data.flows);
          setDataOrigin(data.data_origin || "SIMULATED");
          setIsRyuLive(Boolean(data.is_ryu_live));
          if (data.stats) {
            setNormalCount(data.stats.normal_count || 0);
            setDdosCount(data.stats.ddos_count || 0);
          }
          if (data.recent_alerts && data.recent_alerts.length > 0) {
            const seen = new Set<string>();
            const uniqueAlerts: SecurityAlert[] = [];
            for (const a of data.recent_alerts) {
              if (a && a.id && !seen.has(a.id)) {
                seen.add(a.id);
                uniqueAlerts.push(a);
              }
            }
            setAlerts(uniqueAlerts);
            const active = uniqueAlerts.find((a: SecurityAlert) => a.status === 'ACTIVE');
            if (active) setLatestActiveAlert(active);
          }
        }
      } catch (err) {
        // Fallback: generate local flows if server is starting
        const attackPresets = [
          { name: "TCP SYN Flood", proto: 6, port: 80, rate: [350, 720], size: [64, 88] },
          { name: "UDP DNS Amplification", proto: 17, port: 53, rate: [450, 850], size: [450, 850] },
          { name: "UDP LDAP Reflection", proto: 17, port: 389, rate: [500, 920], size: [600, 1100] },
          { name: "ICMP Echo Flood", proto: 1, port: 0, rate: [300, 800], size: [64, 110] }
        ];

        const isAttack = trafficMode === 'ddos' || (trafficMode === 'mixed' && Math.random() > 0.45);
        const timeStr = new Date().toTimeString().split(' ')[0];

        const fallbackFlows: LiveFlowItem[] = Array.from({ length: 6 }).map((_, idx) => {
          const attackFlow = isAttack && (idx % 2 === 0 || trafficMode === 'ddos');
          const preset = attackPresets[idx % attackPresets.length];
          const packetRate = attackFlow ? 450 + Math.random() * 300 : 2 + Math.random() * 5;
          const avgPktSize = attackFlow ? preset.size[0] : 350;
          return {
            flow_id: `flow-${idx + 1}`,
            features: {
              ip_src: attackFlow ? "10.0.0.2" : "10.0.0.1",
              ip_dst: "10.0.0.3",
              ip_proto: attackFlow ? preset.proto : 6,
              src_port: 1024 + idx,
              dst_port: attackFlow ? preset.port : 80,
              packet_count: Math.round(packetRate * 3),
              byte_count: Math.round(packetRate * 3 * avgPktSize),
              duration_sec: 3.0,
              packet_rate: Math.round(packetRate * 10) / 10,
              byte_rate: Math.round(packetRate * avgPktSize),
              avg_packet_size: avgPktSize
            },
            classification: {
              prediction: attackFlow ? "🔴 DDOS ATTACK DETECTED" : "🟢 NORMAL TRAFFIC",
              label: attackFlow ? "DDoS" : "NORMAL",
              is_ddos: attackFlow,
              confidence_pct: 99,
              individual_models: {
                "Decision Tree": { prediction: attackFlow ? "DDoS" : "NORMAL", confidence_pct: 99 },
                "Random Forest": { prediction: attackFlow ? "DDoS" : "NORMAL", confidence_pct: 100 },
                "KNN": { prediction: attackFlow ? "DDoS" : "NORMAL", confidence_pct: 99 }
              },
              voting_consensus: "Weighted Soft Voting (RF 40%, DT 30%, KNN 30%)"
            },
            timestamp: timeStr
          };
        });

        setFlows(fallbackFlows);
      }
    };

    fetchLiveStats();
    const interval = setInterval(fetchLiveStats, 2000);
    return () => clearInterval(interval);
  }, [trafficMode]);


  const handleSetTrafficMode = useCallback((mode: 'normal' | 'mixed' | 'ddos') => {
    setTrafficMode(mode);
    fetch('/api/traffic/control', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode })
    }).catch(() => {});
  }, []);

  const handleCustomClassify = (custom: any) => {
    const isDDoS = custom.packet_rate > 85;
    if (isDDoS) {
      setDdosCount(prev => prev + 1);
    } else {
      setNormalCount(prev => prev + 1);
    }
  };

  const handleMitigateAlert = useCallback((alertId: string) => {
    // Call backend mitigation API
    fetch('/api/alerts/mitigate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ alert_id: alertId })
    }).catch(() => {});

    setAlerts(prev => prev.map(a => a.id === alertId ? { ...a, status: 'MITIGATED', dispatched_to_ryu: true } : a));
    if (selectedAlertForModal?.id === alertId) {
      setSelectedAlertForModal(prev => prev ? { ...prev, status: 'MITIGATED', dispatched_to_ryu: true } : null);
    }
    if (latestActiveAlert?.id === alertId) {
      setLatestActiveAlert(prev => prev ? { ...prev, status: 'MITIGATED', dispatched_to_ryu: true } : null);
    }
  }, [selectedAlertForModal, latestActiveAlert]);

  const handleAcknowledgeAlert = useCallback((alertId: string) => {
    fetch('/api/alerts/acknowledge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ alert_id: alertId })
    }).catch(() => {});

    setAlerts(prev => prev.map(a => a.id === alertId ? { ...a, status: 'ACKNOWLEDGED' } : a));
    if (selectedAlertForModal?.id === alertId) {
      setSelectedAlertForModal(prev => prev ? { ...prev, status: 'ACKNOWLEDGED' } : null);
    }
  }, [selectedAlertForModal]);

  const handleDispatchAlert = useCallback((newAlert: SecurityAlert) => {
    setAlerts(prev => {
      const filtered = prev.filter(a => a.id !== newAlert.id);
      return [newAlert, ...filtered].slice(0, 100);
    });
    setLatestActiveAlert(newAlert);
    setToastDismissed(false);
    setSelectedAlertForModal(newAlert);
  }, []);

  const handleLaunchAttackFromTopology = useCallback(async (preset: { rate: number; size: number; proto: number; port: number; type: string; srcIp: string }) => {
    try {
      const custom = {
        ip_src: preset.srcIp || "10.0.0.2",
        ip_dst: "10.0.0.3",
        ip_proto: preset.proto,
        src_port: 49152,
        dst_port: preset.port,
        packet_count: Math.round(preset.rate * 5),
        byte_count: Math.round(preset.rate * 5 * preset.size),
        duration_sec: 5.0,
        packet_rate: preset.rate,
        byte_rate: preset.rate * preset.size,
        avg_packet_size: preset.size
      };

      const res = await fetch('/api/predict', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(custom)
      });
      const data = await res.json();
      if (data && data.alert) {
        handleDispatchAlert(data.alert);
      }
      setDdosCount(prev => prev + 1);
    } catch {
      // offline fallback
    }
  }, [handleDispatchAlert]);

  const activeAlertCount = alerts.filter(a => a.status === 'ACTIVE').length;

  return (
    <div className="min-h-screen bg-slate-50 text-slate-800 flex flex-col font-sans">
      
      {/* Top Academic Header */}
      <header className="border-b border-slate-200/90 bg-white/95 backdrop-blur sticky top-0 z-40 shadow-xs">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-3.5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2.5 bg-indigo-50 text-indigo-600 rounded-xl border border-indigo-200 shadow-xs">
              <Shield className="w-6 h-6" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold text-slate-900 tracking-tight">
                  Intelligent DDoS Attack Detection in Software Defined Networks
                </h1>
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-indigo-100 text-indigo-700 font-semibold border border-indigo-200">
                  Ensemble Learning & Real-time Alerting
                </span>
              </div>
              <p className="text-xs text-slate-500">
                CIC-DDoS2019, CAIDA 2007 & NSL-KDD Benchmarks • Ryu OpenFlow 1.3 FlowStats • Real-time Attack Cause Diagnostics
              </p>
            </div>
          </div>

          {/* Quick Status Badges */}
          <div className="flex items-center gap-2 text-xs">
            {activeAlertCount > 0 ? (
              <div className="px-3 py-1 rounded-lg bg-rose-50 border border-rose-200 flex items-center gap-2 text-rose-700 font-bold animate-pulse shadow-xs">
                <Bell className="w-3.5 h-3.5 text-rose-600" />
                <span>{activeAlertCount} Active Attack Alerts</span>
              </div>
            ) : (
              <div className="px-3 py-1 rounded-lg bg-emerald-50 border border-emerald-200 flex items-center gap-2 text-emerald-700 font-semibold shadow-xs">
                <span className="w-2 h-2 rounded-full bg-emerald-500"></span>
                <span>SDN Network Secure</span>
              </div>
            )}

            <div className="px-3 py-1 rounded-lg bg-slate-100 border border-slate-200 flex items-center gap-2">
              <div className={`w-2 h-2 rounded-full ${isRyuLive ? "bg-emerald-500 animate-pulse" : "bg-indigo-500"}`} />
              <span className="text-slate-700 font-mono text-[11px] font-medium">
                {isRyuLive ? "Ryu SDN Switch Live" : "OpenFlow 1.3 Pipeline"} ({dataOrigin})
              </span>
            </div>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="max-w-7xl mx-auto px-4 sm:px-6 flex flex-wrap items-center justify-between border-t border-slate-200/80 pt-1.5 pb-1.5 gap-2">
          <div className="flex gap-2">
            <button
              id="nav-tab-overview"
              onClick={() => setActiveTab('overview')}
              className={`px-3.5 py-2 text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-all ${
                activeTab === 'overview'
                  ? 'bg-indigo-600 text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
              }`}
            >
              <Activity className="w-3.5 h-3.5" />
              <span>Live SDN Monitor & Alerting</span>
            </button>

            <button
              id="nav-tab-models"
              onClick={() => setActiveTab('models')}
              className={`px-3.5 py-2 text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-all ${
                activeTab === 'models'
                  ? 'bg-indigo-600 text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
              }`}
            >
              <BarChart2 className="w-3.5 h-3.5" />
              <span>Datasets & Model Evaluation</span>
            </button>

            <button
              id="nav-tab-features"
              onClick={() => setActiveTab('features')}
              className={`px-3.5 py-2 text-xs font-semibold rounded-lg flex items-center gap-1.5 transition-all ${
                activeTab === 'features'
                  ? 'bg-indigo-600 text-white shadow-xs'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
              }`}
            >
              <Sliders className="w-3.5 h-3.5" />
              <span>Feature Selection Ranking</span>
            </button>
          </div>

          {/* Quick Switch Dataset Pill */}
          <div className="flex items-center gap-1.5 text-xs text-slate-500">
            <span className="text-[11px] font-medium">Benchmark:</span>
            <select
              value={activeDataset}
              onChange={(e) => setActiveDataset(e.target.value)}
              className="bg-white border border-slate-300 text-indigo-700 font-semibold rounded-lg px-2.5 py-1 text-xs outline-none focus:border-indigo-500 shadow-2xs"
            >
              <option value="cic_ddos2019">CIC-DDoS2019 Benchmark</option>
              <option value="caida">CAIDA DDoS 2007 Benchmark</option>
              <option value="nsl_kdd">NSL-KDD Benchmark (KDDTest+)</option>
              <option value="sdn_openflow">SDN OpenFlow Native Telemetry</option>
            </select>
          </div>
        </div>
      </header>

      {/* Real-time DDoS Attack Notification Toast Banner */}
      {!toastDismissed && latestActiveAlert && latestActiveAlert.status === 'ACTIVE' && (
        <div className="px-4 sm:px-6 pt-4 max-w-7xl mx-auto w-full">
          <LiveAlertToast
            latestAlert={latestActiveAlert}
            onInspect={(alert) => setSelectedAlertForModal(alert)}
            onMitigate={handleMitigateAlert}
            onDismiss={() => setToastDismissed(true)}
          />
        </div>
      )}

      {/* Main Content Area */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6">
        
        {/* TAB 1: Live Overview & Topology */}
        {activeTab === 'overview' && (
          <div className="space-y-6">
            <SdnTopologyView
              trafficMode={trafficMode}
              ddosCount={ddosCount}
              normalCount={normalCount}
              onLaunchAttack={handleLaunchAttackFromTopology}
            />
            <LiveDetectionDashboard
              flows={flows}
              alerts={alerts}
              trafficMode={trafficMode}
              onSetTrafficMode={handleSetTrafficMode}
              onCustomClassify={handleCustomClassify}
              onInspectAlert={(alert) => setSelectedAlertForModal(alert)}
              onMitigateAlert={handleMitigateAlert}
              onDispatchAlert={handleDispatchAlert}
              isRyuLive={isRyuLive}
              dataOrigin={dataOrigin}
              ddosCount={ddosCount}
            />
          </div>
        )}

        {/* TAB 2: Model Evaluation & Benchmarks */}
        {activeTab === 'models' && (
          <ModelEvaluationView
            metrics={INITIAL_METRICS}
            selectedModel={selectedModel}
            onSelectModel={setSelectedModel}
            activeDataset={activeDataset}
            onSelectDataset={setActiveDataset}
          />
        )}

        {/* TAB 3: Feature Selection */}
        {activeTab === 'features' && (
          <FeatureImportanceView
            features={INITIAL_FEATURE_IMPORTANCE}
          />
        )}

      </main>

      {/* Detailed DDoS Attack Cause & Packet Inspector Modal */}
      <AlertDetailModal
        alert={selectedAlertForModal}
        onClose={() => setSelectedAlertForModal(null)}
        onMitigate={handleMitigateAlert}
        onAcknowledge={handleAcknowledgeAlert}
      />

      {/* Footer */}
      <footer className="border-t border-slate-200 bg-white py-3.5 text-center text-xs text-slate-500">
        Cybersecurity & Machine Learning Project: Intelligent DDoS Attack Detection in Software Defined Networks Using Ensemble Learning (CIC-DDoS2019, CAIDA 2007, NSL-KDD & SDN OpenFlow)
      </footer>

    </div>
  );
}
