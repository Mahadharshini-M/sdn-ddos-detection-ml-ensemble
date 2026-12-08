import React from 'react';
import { Network, Server, Shield, Laptop, ArrowRight } from 'lucide-react';

interface SdnTopologyViewProps {
  trafficMode: 'normal' | 'ddos' | 'mixed';
  ddosCount: number;
  normalCount: number;
  onLaunchAttack?: (preset: { rate: number; size: number; proto: number; port: number; type: string; srcIp: string }) => void;
}

export const SdnTopologyView: React.FC<SdnTopologyViewProps> = ({
  trafficMode,
  ddosCount,
  normalCount,
  onLaunchAttack
}) => {
  return (
    <div id="sdn-topology-card" className="bg-white border border-slate-200/90 rounded-xl p-5 shadow-xs text-slate-800">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-4 pb-3 border-b border-slate-200">
        <div className="flex items-center gap-2">
          <div className="p-2 bg-indigo-50 text-indigo-600 rounded-lg border border-indigo-200">
            <Network className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-900">SDN Network Topology (Mininet + Ryu)</h2>
            <p className="text-xs text-slate-500">OpenFlow 1.3 switch with periodic flow statistics collection</p>
          </div>
        </div>
        
        <div className="flex items-center gap-2 text-xs">
          <span className="px-2.5 py-1 rounded-md bg-emerald-50 text-emerald-700 border border-emerald-200 font-medium">
            Ryu Controller: Active (:6653)
          </span>
          <span className="px-2.5 py-1 rounded-md bg-slate-100 text-slate-700 border border-slate-200">
            Switch: s1 (OVS 1.3)
          </span>
        </div>
      </div>

      {/* Visual Topology Diagram */}
      <div className="relative bg-slate-50/80 rounded-xl p-6 border border-slate-200 overflow-hidden">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 items-center">
          
          {/* Left: Hosts h1 & h2 */}
          <div className="space-y-4">
            {/* Host h1 - Normal Client */}
            <div id="host-h1" className="p-3.5 rounded-lg border bg-white border-slate-200 transition-all hover:border-emerald-500/50 shadow-2xs">
              <div className="flex items-center justify-between mb-1.5">
                <div className="flex items-center gap-2">
                  <Laptop className="w-4 h-4 text-emerald-600" />
                  <span className="font-semibold text-sm text-slate-800">Host h1 (Client)</span>
                </div>
                <span className="text-[11px] px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200 font-medium">
                  Benign
                </span>
              </div>
              <div className="text-xs text-slate-500 font-mono space-y-0.5">
                <div>IP: 10.0.0.1 / 24</div>
                <div>Port: Port 1 (s1)</div>
                <div className="text-emerald-700 font-sans mt-1 font-medium">Normal HTTP / ICMP bursts (1-5 pkts/s)</div>
              </div>
            </div>

            {/* Host h2 - Attacker Host */}
            <div id="host-h2" className={`p-3.5 rounded-lg border transition-all shadow-2xs ${
              trafficMode === 'ddos' || trafficMode === 'mixed'
                ? 'bg-rose-50 border-rose-300 shadow-xs'
                : 'bg-white border-slate-200'
            }`}>
              <div className="flex items-center justify-between mb-1.5">
                <div className="flex items-center gap-2">
                  <Laptop className={`w-4 h-4 ${trafficMode !== 'normal' ? 'text-rose-600 animate-pulse' : 'text-slate-400'}`} />
                  <span className="font-semibold text-sm text-slate-800">Host h2 (Attacker)</span>
                </div>
                <span className={`text-[11px] px-2 py-0.5 rounded font-medium ${
                  trafficMode !== 'normal'
                    ? 'bg-rose-100 text-rose-700 border border-rose-300'
                    : 'bg-slate-100 text-slate-600 border border-slate-200'
                }`}>
                  {trafficMode !== 'normal' ? 'Flooding Active' : 'Standby'}
                </span>
              </div>
              <div className="text-xs text-slate-500 font-mono space-y-0.5">
                <div>IP: 10.0.0.2 / 24</div>
                <div>Port: Port 2 (s1)</div>
                <div className={`${trafficMode !== 'normal' ? 'text-rose-700 font-semibold' : 'text-slate-500'} font-sans mt-1`}>
                  {trafficMode !== 'normal' ? 'Controlled UDP/SYN Flood (250+ pkts/s)' : 'Controlled Traffic Generator'}
                </div>
              </div>

              {onLaunchAttack && (
                <div className="mt-2.5 pt-2 border-t border-rose-200/80">
                  <div className="text-[10px] text-slate-600 font-medium mb-1.5 flex items-center justify-between">
                    <span>⚡ Launch Attack from Host h2:</span>
                  </div>
                  <div className="grid grid-cols-2 gap-1.5">
                    <button
                      onClick={() => onLaunchAttack({ rate: 640, size: 68, proto: 6, port: 80, type: 'TCP SYN Flood', srcIp: '10.0.0.2' })}
                      className="px-2 py-1 rounded bg-rose-600 hover:bg-rose-700 text-white text-[10px] font-semibold transition-all shadow-2xs"
                    >
                      SYN Flood (:80)
                    </button>
                    <button
                      onClick={() => onLaunchAttack({ rate: 780, size: 512, proto: 17, port: 53, type: 'UDP DNS Flood', srcIp: '10.0.0.2' })}
                      className="px-2 py-1 rounded bg-amber-600 hover:bg-amber-700 text-white text-[10px] font-semibold transition-all shadow-2xs"
                    >
                      DNS Flood (:53)
                    </button>
                    <button
                      onClick={() => onLaunchAttack({ rate: 820, size: 850, proto: 17, port: 389, type: 'LDAP Reflection', srcIp: '10.0.0.9' })}
                      className="px-2 py-1 rounded bg-orange-600 hover:bg-orange-700 text-white text-[10px] font-semibold transition-all shadow-2xs"
                    >
                      LDAP (:389)
                    </button>
                    <button
                      onClick={() => onLaunchAttack({ rate: 890, size: 84, proto: 1, port: 0, type: 'ICMP Smurf', srcIp: '10.0.0.11' })}
                      className="px-2 py-1 rounded bg-red-600 hover:bg-red-700 text-white text-[10px] font-semibold transition-all shadow-2xs"
                    >
                      ICMP Smurf
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Center: OpenFlow Switch s1 & Ryu Controller */}
          <div className="flex flex-col items-center justify-center space-y-4 text-center">
            {/* Ryu Controller Node */}
            <div id="ryu-controller-node" className="w-full max-w-[220px] p-3 rounded-lg bg-indigo-50 border border-indigo-200 shadow-xs">
              <div className="flex items-center justify-center gap-2 text-indigo-700 font-semibold text-xs mb-1">
                <Shield className="w-4 h-4 text-indigo-600" />
                <span>Ryu SDN Controller</span>
              </div>
              <div className="text-[11px] text-indigo-800 font-mono font-medium">127.0.0.1:6653</div>
              <div className="text-[10px] text-slate-500 mt-0.5">FlowStats Polling: 2.0s</div>
              <div className="mt-1 text-[10px] px-1.5 py-0.5 rounded bg-indigo-100 text-indigo-700 font-semibold border border-indigo-200">
                Receives Flow-Mod Drop Rules
              </div>
            </div>

            {/* Connecting OpenFlow Link Line */}
            <div className="flex items-center gap-1 text-[11px] text-indigo-600 font-mono font-medium">
              <span>↕ OFPFlowStats</span>
            </div>

            {/* Switch s1 */}
            <div id="switch-s1-node" className="w-full max-w-[220px] p-4 rounded-lg bg-white border border-slate-300 shadow-xs">
              <div className="flex items-center justify-center gap-2 text-slate-800 font-bold text-sm mb-1">
                <Network className="w-4 h-4 text-blue-600" />
                <span>Switch s1 (OVS)</span>
              </div>
              <div className="text-[11px] text-slate-500 font-mono">DPID: 0000000000000001</div>
              <div className="text-xs text-emerald-700 mt-1.5 font-semibold">OpenFlow 1.3 Active</div>
            </div>
          </div>

          {/* Right: Target Server h3 */}
          <div className="space-y-4">
            <div id="host-h3-target" className="p-4 rounded-lg border bg-white border-slate-200 shadow-2xs">
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-2">
                  <Server className="w-4 h-4 text-amber-600" />
                  <span className="font-semibold text-sm text-slate-800">Host h3 (Target Server)</span>
                </div>
                <span className="text-[11px] px-2 py-0.5 rounded bg-amber-50 text-amber-700 border border-amber-200 font-medium">
                  Target Endpoint
                </span>
              </div>
              <div className="text-xs text-slate-500 font-mono space-y-1">
                <div>IP: 10.0.0.3 / 24</div>
                <div>Ports: 80 (HTTP), 443 (HTTPS)</div>
                <div>Port: Port 3 (s1)</div>
              </div>
              
              <div className="mt-3 pt-2.5 border-t border-slate-200 grid grid-cols-2 gap-2 text-center text-xs">
                <div className="p-1.5 rounded bg-emerald-50 border border-emerald-200">
                  <div className="text-slate-500 text-[10px]">Normal Flows</div>
                  <div className="text-emerald-700 font-bold">{normalCount}</div>
                </div>
                <div className="p-1.5 rounded bg-rose-50 border border-rose-200">
                  <div className="text-slate-500 text-[10px]">DDoS Detected</div>
                  <div className="text-rose-700 font-bold">{ddosCount}</div>
                </div>
              </div>
            </div>
          </div>

        </div>

        {/* Mininet & Ryu Execution Guide Accordion */}
        <div className="mt-5 pt-4 border-t border-slate-200">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
            <span className="text-xs font-semibold text-indigo-700 flex items-center gap-1.5">
              <span>⚡ Terminal Execution Workflow (Mandatory SDN Infrastructure)</span>
            </span>
            <span className="text-[11px] text-slate-500 font-mono">OpenFlow 1.3 | Port 6653 | Mininet CLI</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            <div className="p-2.5 rounded-lg bg-white border border-slate-200 shadow-2xs">
              <div className="text-slate-700 font-semibold mb-1">1. Start Ryu Controller</div>
              <code className="text-[11px] text-emerald-700 bg-slate-50 border border-slate-200 p-1.5 rounded block font-mono">
                ryu-manager controller/ryu_controller.py
              </code>
              <div className="text-[10px] text-slate-500 mt-1">Runs OpenFlow 1.3 listener on :6653 & polls FlowStats every 2.0s</div>
            </div>
            <div className="p-2.5 rounded-lg bg-white border border-slate-200 shadow-2xs">
              <div className="text-slate-700 font-semibold mb-1">2. Launch Mininet Topology</div>
              <code className="text-[11px] text-indigo-700 bg-slate-50 border border-slate-200 p-1.5 rounded block font-mono">
                sudo python3 sdn/topology.py
              </code>
              <div className="text-[10px] text-slate-500 mt-1">Provisions h1, h2, h3, Open vSwitch s1 connected to Ryu c0</div>
            </div>
            <div className="p-2.5 rounded-lg bg-white border border-slate-200 shadow-2xs">
              <div className="text-slate-700 font-semibold mb-1">3. Generate Traffic</div>
              <code className="text-[11px] text-amber-700 bg-slate-50 border border-slate-200 p-1.5 rounded block font-mono">
                python3 sdn/traffic_generator.py --mode ddos --rate 300
              </code>
              <div className="text-[10px] text-slate-500 mt-1">Generates attack vectors (SYN/UDP/ICMP) against target 10.0.0.3</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
