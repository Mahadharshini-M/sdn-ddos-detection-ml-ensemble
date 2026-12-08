import { FlowFeatures, SecurityAlert } from './types';

export interface AttackDiagnosis {
  is_attack: boolean;
  attack_type: string;
  attack_category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  cause_explanation: string;
  packet_fingerprint: string;
  mitigation_action: string;
}

/**
 * Evaluates network packet characteristics to diagnose the exact DDoS attack type,
 * underlying exploit mechanism, and corresponding OpenFlow 1.3 switch mitigation.
 */
export function diagnosePacketAttack(features: FlowFeatures): AttackDiagnosis {
  const { ip_proto, dst_port, src_port, packet_rate, avg_packet_size, byte_rate, ip_src, ip_dst } = features;

  if (packet_rate < 50 && avg_packet_size > 180) {
    return {
      is_attack: false,
      attack_type: "Benign Traffic",
      attack_category: "Normal Flow",
      severity: "LOW",
      cause_explanation: "Packet transmission rate and payload size align with standard benign network traffic.",
      packet_fingerprint: `Proto: ${ip_proto === 6 ? 'TCP' : (ip_proto === 17 ? 'UDP' : 'ICMP')} | ${packet_rate.toFixed(1)} pkts/s | ${avg_packet_size.toFixed(1)} B/pkt`,
      mitigation_action: "Standard OpenFlow forwarding rule active. No filtering needed."
    };
  }

  // 1. TCP SYN Flood Attack (Neptune / TCP Volumetric Flood)
  if (ip_proto === 6 && avg_packet_size <= 120 && (packet_rate > 75 || [80, 443, 8080, 22].includes(dst_port))) {
    return {
      is_attack: true,
      attack_type: "TCP SYN Flood Attack (Neptune)",
      attack_category: "Protocol Exploitation & Volumetric",
      severity: packet_rate > 350 ? "CRITICAL" : "HIGH",
      cause_explanation: `High-frequency TCP connection burst (${packet_rate.toFixed(1)} pkts/s) detected with minimal SYN packet payloads (${avg_packet_size.toFixed(1)} bytes) directed at port ${dst_port}. The attacker is attempting to exhaust the target server's TCP half-open backlog connection queue (SYN received state) and saturate the SDN switch OpenFlow flow-table memory.`,
      packet_fingerprint: `Proto: TCP | DstPort: ${dst_port} | Rate: ${packet_rate.toFixed(1)} pkts/s | AvgSize: ${avg_packet_size.toFixed(1)} B | Throughput: ${(byte_rate / 1024).toFixed(1)} KB/s`,
      mitigation_action: `OpenFlow 1.3 OFPFlowMod DROP command installed on Switch s1 with Priority 65535 [Match: in_port=2, dl_type=0x0800, nw_src=${ip_src}, nw_dst=${ip_dst}, nw_proto=6, tp_dst=${dst_port}] with hard_timeout=120s.`
    };
  }

  // 2. UDP DNS Amplification Flood
  if (ip_proto === 17 && (dst_port === 53 || src_port === 53)) {
    return {
      is_attack: true,
      attack_type: "UDP DNS Amplification Flood",
      attack_category: "Reflection & Amplification",
      severity: "CRITICAL",
      cause_explanation: `Volumetric UDP packet flood exploiting open DNS resolvers on port 53. Spoofed requests generated ${packet_rate.toFixed(1)} pkts/s (${(byte_rate / 1024).toFixed(1)} KB/s), leveraging EDNS0 large record responses to amplify payload volume by up to 54x, saturating target link bandwidth.`,
      packet_fingerprint: `Proto: UDP | DstPort: 53 | Rate: ${packet_rate.toFixed(1)} pkts/s | AvgSize: ${avg_packet_size.toFixed(1)} B | Amplification: High`,
      mitigation_action: `OpenFlow 1.3 OFPMeterMod rate-limiter applied to Port 53 + OFPFlowMod temporary DROP rule for unauthorized recursive DNS queries from source ${ip_src}.`
    };
  }

  // 3. UDP LDAP / CLDAP Reflection Flood (CIC-DDoS2019 primary vector)
  if (ip_proto === 17 && (dst_port === 389 || src_port === 389)) {
    return {
      is_attack: true,
      attack_type: "UDP LDAP Reflection Flood (CIC-DDoS2019 Vector)",
      attack_category: "Reflection & Amplification",
      severity: "CRITICAL",
      cause_explanation: `High-impact Connectionless LDAP (CLDAP) reflection attack detected on UDP port 389. Attacker sent spoofed search queries to vulnerable directory servers, causing massive payload amplification (${avg_packet_size.toFixed(1)} bytes/packet, ${packet_rate.toFixed(1)} pkts/s) focused on victim ${ip_dst}.`,
      packet_fingerprint: `Proto: UDP | DstPort: 389 | Rate: ${packet_rate.toFixed(1)} pkts/s | AvgSize: ${avg_packet_size.toFixed(1)} B | Payload: CLDAP RootDSE`,
      mitigation_action: `Controller issued OpenFlow 1.3 OFPFlowMod to block incoming UDP traffic on port 389 from external reflector IPs and drop matching packets at the boundary switch ingress.`
    };
  }

  // 4. ICMP Echo Flood (Smurf Attack / Ping of Death)
  if (ip_proto === 1 || dst_port === 0) {
    return {
      is_attack: true,
      attack_type: "ICMP Echo Volumetric Flood (Smurf / Ping of Death)",
      attack_category: "Volumetric Control Protocol Flood",
      severity: packet_rate > 300 ? "CRITICAL" : "HIGH",
      cause_explanation: `Excessive ICMP Echo Request flood (${packet_rate.toFixed(1)} pkts/s, ${avg_packet_size.toFixed(1)} bytes) aimed at host ${ip_dst}. This packet anomaly exhausts CPU interrupt cycles on the target host operating system and fills the OpenFlow controller's asynchronous Packet-In buffer queue.`,
      packet_fingerprint: `Proto: ICMP (Type 8 Echo) | Rate: ${packet_rate.toFixed(1)} pkts/s | AvgSize: ${avg_packet_size.toFixed(1)} B`,
      mitigation_action: `OpenFlow 1.3 flow rule installed to throttle ICMP type 8 traffic to 5 pkts/s via OFPInstructionMeter; excessive ICMP packets dropped immediately.`
    };
  }

  // 5. Generic UDP Volumetric Flood
  if (ip_proto === 17) {
    return {
      is_attack: true,
      attack_type: "UDP Volumetric Packet Flood",
      attack_category: "Volumetric Bandwidth Exhaustion",
      severity: packet_rate > 250 ? "CRITICAL" : "HIGH",
      cause_explanation: `Stateless UDP packet storm flooding port ${dst_port} at ${packet_rate.toFixed(1)} pkts/s. Because UDP does not require connection state, the attacker is pushing continuous data (${(byte_rate / 1024).toFixed(1)} KB/s) to force the destination server to reply with ICMP Destination Unreachable packets, consuming outbound bandwidth.`,
      packet_fingerprint: `Proto: UDP | DstPort: ${dst_port} | Rate: ${packet_rate.toFixed(1)} pkts/s | AvgSize: ${avg_packet_size.toFixed(1)} B`,
      mitigation_action: `OpenFlow 1.3 DROP flow installed on ingress switch port for match [ip_src=${ip_src}, ip_proto=17] with idle_timeout=60s.`
    };
  }

  // 6. HTTP Application-Layer Volumetric Flood
  if (ip_proto === 6 && [80, 443, 8080].includes(dst_port) && avg_packet_size > 140) {
    return {
      is_attack: true,
      attack_type: "HTTP Layer-7 Volumetric Flood (Slowloris/GET Flood)",
      attack_category: "Application Layer DoS",
      severity: "HIGH",
      cause_explanation: `Layer-7 application-level flood detected targeting web application port ${dst_port}. Flow contains anomalous request bursts (${packet_rate.toFixed(1)} pkts/s) designed to consume web server worker threads and database connection pools.`,
      packet_fingerprint: `Proto: TCP | DstPort: ${dst_port} | Rate: ${packet_rate.toFixed(1)} pkts/s | AvgSize: ${avg_packet_size.toFixed(1)} B`,
      mitigation_action: `SDN Controller redirected connection to reverse-proxy verification challenge; installed temporary rate-limit flow mod on switch table.`
    };
  }

  // 7. General Volumetric Flood
  return {
    is_attack: true,
    attack_type: "Volumetric DDoS Flow Anomaly",
    attack_category: "Volumetric Flood",
    severity: "HIGH",
    cause_explanation: `General volumetric flow anomaly exceeding statistical baseline with ${packet_rate.toFixed(1)} pkts/s and ${(byte_rate / 1024).toFixed(1)} KB/s bandwidth consumption.`,
    packet_fingerprint: `Proto: ${ip_proto === 6 ? 'TCP' : 'UDP'} | Rate: ${packet_rate.toFixed(1)} pkts/s | AvgSize: ${avg_packet_size.toFixed(1)} B`,
    mitigation_action: `OpenFlow 1.3 OFPFlowMod DROP applied to matching flow identifier.`
  };
}

export function buildSecurityAlert(
  flowFeatures: FlowFeatures,
  confidencePct: number,
  overrideTime?: string
): SecurityAlert {
  const diag = diagnosePacketAttack(flowFeatures);
  const now = new Date();
  const timeStr = overrideTime || now.toTimeString().split(' ')[0];

  return {
    id: `alert-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
    timestamp: timeStr,
    src_ip: flowFeatures.ip_src,
    dst_ip: flowFeatures.ip_dst,
    protocol: flowFeatures.ip_proto === 6 ? 'TCP' : (flowFeatures.ip_proto === 17 ? 'UDP' : 'ICMP'),
    target_port: flowFeatures.dst_port,
    packet_rate: `${flowFeatures.packet_rate.toFixed(1)} pkts/s`,
    avg_packet_size: flowFeatures.avg_packet_size,
    confidence: `${confidencePct}%`,
    severity: diag.severity as "CRITICAL" | "HIGH" | "MEDIUM",
    attack_type: diag.attack_type,
    attack_category: diag.attack_category,
    cause_explanation: diag.cause_explanation,
    packet_fingerprint: diag.packet_fingerprint,
    mitigation_action: diag.mitigation_action,
    status: "ACTIVE"
  };
}
