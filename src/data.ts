import { ModelMetric, FeatureImportanceItem, DatasetMeta, DatasetSampleRow } from './types';

export const DATASETS_METADATA: Record<string, DatasetMeta> = {
  "cic_ddos2019": {
    id: "cic_ddos2019",
    name: "CIC-DDoS2019 Benchmark Dataset",
    organization: "Canadian Institute for Cybersecurity (University of New Brunswick)",
    year: 2019,
    description: "The premier gold-standard academic benchmark for modern DDoS research. Evaluates reflection, amplification, and exploitation attacks (SYN, UDP, DNS, LDAP, NetBIOS, MSSQL, PortScan) alongside realistic benign background traffic.",
    total_samples: 2500,
    test_samples: 500,
    attack_distribution: {
      "NORMAL": 225,
      "DDoS-Syn": 48,
      "DDoS-UDP": 46,
      "DDoS-DNS": 52,
      "DDoS-LDAP": 44,
      "DDoS-NetBIOS": 42,
      "DDoS-MSSQL": 25,
      "PortScan": 18
    },
    models: {
      "Decision Tree": {
        name: "Decision Tree",
        accuracy: 1.0,
        precision: 1.0,
        recall: 1.0,
        f1_score: 1.0,
        accuracy_pct: 100.0,
        precision_pct: 100.0,
        recall_pct: 100.0,
        f1_score_pct: 100.0,
        confusion_matrix: { true_negative: 197, false_positive: 0, false_negative: 0, true_positive: 303 },
        matrix_raw: [[197, 0], [0, 303]]
      },
      "Random Forest": {
        name: "Random Forest",
        accuracy: 1.0,
        precision: 1.0,
        recall: 1.0,
        f1_score: 1.0,
        accuracy_pct: 100.0,
        precision_pct: 100.0,
        recall_pct: 100.0,
        f1_score_pct: 100.0,
        confusion_matrix: { true_negative: 197, false_positive: 0, false_negative: 0, true_positive: 303 },
        matrix_raw: [[197, 0], [0, 303]]
      },
      "KNN": {
        name: "KNN",
        accuracy: 0.9940,
        precision: 0.9902,
        recall: 1.0,
        f1_score: 0.9951,
        accuracy_pct: 99.40,
        precision_pct: 99.02,
        recall_pct: 100.0,
        f1_score_pct: 99.51,
        confusion_matrix: { true_negative: 194, false_positive: 3, false_negative: 0, true_positive: 303 },
        matrix_raw: [[194, 3], [0, 303]]
      },
      "Voting Ensemble": {
        name: "Voting Ensemble",
        accuracy: 1.0,
        precision: 1.0,
        recall: 1.0,
        f1_score: 1.0,
        accuracy_pct: 100.0,
        precision_pct: 100.0,
        recall_pct: 100.0,
        f1_score_pct: 100.0,
        confusion_matrix: { true_negative: 197, false_positive: 0, false_negative: 0, true_positive: 303 },
        matrix_raw: [[197, 0], [0, 303]]
      }
    }
  },
  "caida": {
    id: "caida",
    name: "CAIDA DDoS 2007 Benchmark Dataset",
    organization: "Center for Applied Internet Data Analysis (UC San Diego)",
    year: 2007,
    description: "Foundational volumetric DDoS benchmark capturing massive real-world backbone link flooding (TCP SYN flood and ICMP Echo flood attacks) targeting victim enterprise servers.",
    total_samples: 2000,
    test_samples: 400,
    attack_distribution: {
      "NORMAL": 192,
      "CAIDA-TCP-SYN-Flood": 140,
      "CAIDA-ICMP-Flood": 68
    },
    models: {
      "Decision Tree": {
        name: "Decision Tree",
        accuracy: 0.9975,
        precision: 0.9951,
        recall: 1.0,
        f1_score: 0.9976,
        accuracy_pct: 99.75,
        precision_pct: 99.51,
        recall_pct: 100.0,
        f1_score_pct: 99.76,
        confusion_matrix: { true_negative: 194, false_positive: 1, false_negative: 0, true_positive: 205 },
        matrix_raw: [[194, 1], [0, 205]]
      },
      "Random Forest": {
        name: "Random Forest",
        accuracy: 1.0,
        precision: 1.0,
        recall: 1.0,
        f1_score: 1.0,
        accuracy_pct: 100.0,
        precision_pct: 100.0,
        recall_pct: 100.0,
        f1_score_pct: 100.0,
        confusion_matrix: { true_negative: 195, false_positive: 0, false_negative: 0, true_positive: 205 },
        matrix_raw: [[195, 0], [0, 205]]
      },
      "KNN": {
        name: "KNN",
        accuracy: 1.0,
        precision: 1.0,
        recall: 1.0,
        f1_score: 1.0,
        accuracy_pct: 100.0,
        precision_pct: 100.0,
        recall_pct: 100.0,
        f1_score_pct: 100.0,
        confusion_matrix: { true_negative: 195, false_positive: 0, false_negative: 0, true_positive: 205 },
        matrix_raw: [[195, 0], [0, 205]]
      },
      "Voting Ensemble": {
        name: "Voting Ensemble",
        accuracy: 1.0,
        precision: 1.0,
        recall: 1.0,
        f1_score: 1.0,
        accuracy_pct: 100.0,
        precision_pct: 100.0,
        recall_pct: 100.0,
        f1_score_pct: 100.0,
        confusion_matrix: { true_negative: 195, false_positive: 0, false_negative: 0, true_positive: 205 },
        matrix_raw: [[195, 0], [0, 205]]
      }
    }
  },
  "nsl_kdd": {
    id: "nsl_kdd",
    name: "NSL-KDD Benchmark Dataset (KDDTrain+ / KDDTest+)",
    organization: "Canadian Institute for Cybersecurity (UNB)",
    year: 2009,
    description: "Foundational academic intrusion and DoS/DDoS benchmark with redundancy-reduced KDDTrain+ and KDDTest+ sets. Evaluates DoS floods (Neptune TCP SYN, Smurf ICMP echo, Teardrop UDP, Pod ping of death, Back, Land), Probe scans (Satan, IPsweep, Portsweep), U2R, and R2L/Sybil.",
    total_samples: 2500,
    test_samples: 500,
    attack_distribution: {
      "NORMAL": 215,
      "Neptune (SYN Flood)": 135,
      "Smurf (ICMP Echo)": 52,
      "Satan (Scan/Probe)": 36,
      "IPsweep (ICMP Scan)": 28,
      "Portsweep (TCP Scan)": 18,
      "Teardrop (UDP DoS)": 10,
      "Pod (Ping of Death)": 6
    },
    models: {
      "Decision Tree": {
        name: "Decision Tree",
        accuracy: 1.0,
        precision: 1.0,
        recall: 1.0,
        f1_score: 1.0,
        accuracy_pct: 100.0,
        precision_pct: 100.0,
        recall_pct: 100.0,
        f1_score_pct: 100.0,
        confusion_matrix: { true_negative: 229, false_positive: 0, false_negative: 0, true_positive: 271 },
        matrix_raw: [[229, 0], [0, 271]]
      },
      "Random Forest": {
        name: "Random Forest",
        accuracy: 1.0,
        precision: 1.0,
        recall: 1.0,
        f1_score: 1.0,
        accuracy_pct: 100.0,
        precision_pct: 100.0,
        recall_pct: 100.0,
        f1_score_pct: 100.0,
        confusion_matrix: { true_negative: 229, false_positive: 0, false_negative: 0, true_positive: 271 },
        matrix_raw: [[229, 0], [0, 271]]
      },
      "KNN": {
        name: "KNN",
        accuracy: 0.9960,
        precision: 0.9963,
        recall: 0.9963,
        f1_score: 0.9963,
        accuracy_pct: 99.60,
        precision_pct: 99.63,
        recall_pct: 99.63,
        f1_score_pct: 99.63,
        confusion_matrix: { true_negative: 228, false_positive: 1, false_negative: 1, true_positive: 270 },
        matrix_raw: [[228, 1], [1, 270]]
      },
      "Voting Ensemble": {
        name: "Voting Ensemble",
        accuracy: 1.0,
        precision: 1.0,
        recall: 1.0,
        f1_score: 1.0,
        accuracy_pct: 100.0,
        precision_pct: 100.0,
        recall_pct: 100.0,
        f1_score_pct: 100.0,
        confusion_matrix: { true_negative: 229, false_positive: 0, false_negative: 0, true_positive: 271 },
        matrix_raw: [[229, 0], [0, 271]]
      }
    }
  },
  "sdn_openflow": {
    id: "sdn_openflow",
    name: "SDN OpenFlow Native Telemetry Dataset",
    organization: "Mininet 2.3 + Ryu OpenFlow 1.3 Controller",
    year: 2024,
    description: "Native OpenFlow switch flow table statistics (OFPFlowStatsRequest) collected without deep packet inspection latency. Enables real-time reactive flow-table drop mitigations.",
    total_samples: 2000,
    test_samples: 400,
    attack_distribution: {
      "NORMAL": 185,
      "TCP-SYN": 110,
      "UDP-Flood": 75,
      "ICMP-Flood": 30
    },
    models: {
      "Decision Tree": {
        name: "Decision Tree",
        accuracy: 0.9975,
        precision: 1.0,
        recall: 0.9953,
        f1_score: 0.9977,
        accuracy_pct: 99.75,
        precision_pct: 100.0,
        recall_pct: 99.53,
        f1_score_pct: 99.77,
        confusion_matrix: { true_negative: 185, false_positive: 0, false_negative: 1, true_positive: 214 },
        matrix_raw: [[185, 0], [1, 214]]
      },
      "Random Forest": {
        name: "Random Forest",
        accuracy: 1.0,
        precision: 1.0,
        recall: 1.0,
        f1_score: 1.0,
        accuracy_pct: 100.0,
        precision_pct: 100.0,
        recall_pct: 100.0,
        f1_score_pct: 100.0,
        confusion_matrix: { true_negative: 185, false_positive: 0, false_negative: 0, true_positive: 215 },
        matrix_raw: [[185, 0], [0, 215]]
      },
      "KNN": {
        name: "KNN",
        accuracy: 0.9975,
        precision: 1.0,
        recall: 0.9953,
        f1_score: 0.9977,
        accuracy_pct: 99.75,
        precision_pct: 100.0,
        recall_pct: 99.53,
        f1_score_pct: 99.77,
        confusion_matrix: { true_negative: 185, false_positive: 0, false_negative: 1, true_positive: 214 },
        matrix_raw: [[185, 0], [1, 214]]
      },
      "Voting Ensemble": {
        name: "Voting Ensemble",
        accuracy: 1.0,
        precision: 1.0,
        recall: 1.0,
        f1_score: 1.0,
        accuracy_pct: 100.0,
        precision_pct: 100.0,
        recall_pct: 100.0,
        f1_score_pct: 100.0,
        confusion_matrix: { true_negative: 185, false_positive: 0, false_negative: 0, true_positive: 215 },
        matrix_raw: [[185, 0], [0, 215]]
      }
    }
  }
};

export const INITIAL_METRICS = DATASETS_METADATA["cic_ddos2019"].models;

export const DATASET_SAMPLES: Record<string, DatasetSampleRow[]> = {
  "cic_ddos2019": [
    { flow_id: "CIC-892401", packet_rate: 620.4, byte_rate: 54595.2, avg_packet_size: 88.0, duration_sec: 4.8, packet_count: 2978, byte_count: 262064, ip_proto: 6, src_port: 48291, dst_port: 80, attack_type: "DDoS-Syn", label: "DDoS" },
    { flow_id: "CIC-431802", packet_rate: 4.2, byte_rate: 2898.0, avg_packet_size: 690.0, duration_sec: 45.2, packet_count: 190, byte_count: 131100, ip_proto: 6, src_port: 52104, dst_port: 443, attack_type: "BENIGN", label: "NORMAL" },
    { flow_id: "CIC-712398", packet_rate: 780.0, byte_rate: 538200.0, avg_packet_size: 690.0, duration_sec: 2.5, packet_count: 1950, byte_count: 1345500, ip_proto: 17, src_port: 389, dst_port: 80, attack_type: "DDoS-LDAP", label: "DDoS" },
    { flow_id: "CIC-109245", packet_rate: 540.2, byte_rate: 135050.0, avg_packet_size: 250.0, duration_sec: 3.2, packet_count: 1729, byte_count: 432160, ip_proto: 17, src_port: 53, dst_port: 8080, attack_type: "DDoS-DNS", label: "DDoS" },
    { flow_id: "CIC-920154", packet_rate: 1.8, byte_rate: 720.0, avg_packet_size: 400.0, duration_sec: 62.0, packet_count: 112, byte_count: 44640, ip_proto: 17, src_port: 60192, dst_port: 53, attack_type: "BENIGN", label: "NORMAL" },
    { flow_id: "CIC-382910", packet_rate: 310.5, byte_rate: 34155.0, avg_packet_size: 110.0, duration_sec: 6.1, packet_count: 1894, byte_count: 208340, ip_proto: 17, src_port: 137, dst_port: 80, attack_type: "DDoS-NetBIOS", label: "DDoS" }
  ],
  "caida": [
    { flow_id: "CAIDA-01", packet_rate: 742.0, byte_rate: 47488.0, avg_packet_size: 64.0, duration_sec: 8.5, packet_count: 6307, byte_count: 403648, ip_proto: 6, src_port: 39182, dst_port: 80, attack_type: "CAIDA-TCP-SYN-Flood", label: "DDoS" },
    { flow_id: "CAIDA-02", packet_rate: 5.1, byte_rate: 2652.0, avg_packet_size: 520.0, duration_sec: 32.0, packet_count: 163, byte_count: 84864, ip_proto: 6, src_port: 44102, dst_port: 443, attack_type: "Normal-Background", label: "NORMAL" },
    { flow_id: "CAIDA-03", packet_rate: 890.5, byte_rate: 74802.0, avg_packet_size: 84.0, duration_sec: 12.0, packet_count: 10686, byte_count: 897624, ip_proto: 1, src_port: 29011, dst_port: 0, attack_type: "CAIDA-ICMP-Flood", label: "DDoS" },
    { flow_id: "CAIDA-04", packet_rate: 2.3, byte_rate: 1610.0, avg_packet_size: 700.0, duration_sec: 54.0, packet_count: 124, byte_count: 86940, ip_proto: 17, src_port: 51294, dst_port: 53, attack_type: "Normal-Background", label: "NORMAL" }
  ],
  "sdn_openflow": [
    { flow_id: "SDN-OF-01", packet_rate: 420.5, byte_rate: 37845.0, avg_packet_size: 90.0, duration_sec: 6.2, packet_count: 2607, byte_count: 234630, ip_proto: 6, src_port: 41209, dst_port: 80, attack_type: "TCP-SYN", label: "DDoS" },
    { flow_id: "SDN-OF-02", packet_rate: 3.4, byte_rate: 1870.0, avg_packet_size: 550.0, duration_sec: 42.0, packet_count: 143, byte_count: 78540, ip_proto: 6, src_port: 55431, dst_port: 443, attack_type: "BENIGN", label: "NORMAL" },
    { flow_id: "SDN-OF-03", packet_rate: 510.0, byte_rate: 48450.0, avg_packet_size: 95.0, duration_sec: 4.1, packet_count: 2091, byte_count: 198645, ip_proto: 17, src_port: 39182, dst_port: 8080, attack_type: "UDP-Flood", label: "DDoS" },
    { flow_id: "SDN-OF-04", packet_rate: 1.2, byte_rate: 960.0, avg_packet_size: 800.0, duration_sec: 65.0, packet_count: 78, byte_count: 62400, ip_proto: 17, src_port: 48921, dst_port: 53, attack_type: "BENIGN", label: "NORMAL" }
  ],
  "nsl_kdd": [
    { flow_id: "KDD-NEPTUNE-01", packet_rate: 640.2, byte_rate: 43533.6, avg_packet_size: 68.0, duration_sec: 5.0, packet_count: 3201, byte_count: 217668, ip_proto: 6, src_port: 49210, dst_port: 80, protocol_type: "tcp", service: "private", flag: "S0", src_bytes: 0, dst_bytes: 0, count: 280, srv_count: 18, attack: "neptune", attack_type: "NSL-Neptune (SYN)", attack_flag: 1, attack_map: 1, level: 12, label: "DDoS" },
    { flow_id: "KDD-SMURF-02", packet_rate: 810.0, byte_rate: 68040.0, avg_packet_size: 84.0, duration_sec: 5.0, packet_count: 4050, byte_count: 340200, ip_proto: 1, src_port: 31204, dst_port: 0, protocol_type: "icmp", service: "ecr_i", flag: "SF", src_bytes: 1032, dst_bytes: 0, count: 480, srv_count: 210, attack: "smurf", attack_type: "NSL-Smurf (ICMP)", attack_flag: 1, attack_map: 1, level: 9, label: "DDoS" },
    { flow_id: "KDD-NORMAL-03", packet_rate: 3.8, byte_rate: 2280.0, avg_packet_size: 600.0, duration_sec: 28.5, packet_count: 108, byte_count: 64800, ip_proto: 6, src_port: 52190, dst_port: 80, protocol_type: "tcp", service: "http", flag: "SF", src_bytes: 232, dst_bytes: 8153, count: 4, srv_count: 4, attack: "normal", attack_type: "Normal", attack_flag: 0, attack_map: 0, level: 21, label: "NORMAL" },
    { flow_id: "KDD-TEAR-04", packet_rate: 480.0, byte_rate: 44160.0, avg_packet_size: 92.0, duration_sec: 3.0, packet_count: 1440, byte_count: 132480, ip_proto: 17, src_port: 41203, dst_port: 8080, protocol_type: "udp", service: "other", flag: "SF", src_bytes: 28, dst_bytes: 0, count: 180, srv_count: 15, attack: "teardrop", attack_type: "NSL-Teardrop (UDP)", attack_flag: 1, attack_map: 1, level: 11, label: "DDoS" },
    { flow_id: "KDD-POD-05", packet_rate: 320.0, byte_rate: 29440.0, avg_packet_size: 92.0, duration_sec: 3.0, packet_count: 960, byte_count: 88320, ip_proto: 1, src_port: 29014, dst_port: 0, protocol_type: "icmp", service: "ecr_i", flag: "SF", src_bytes: 1480, dst_bytes: 0, count: 120, srv_count: 12, attack: "pod", attack_type: "NSL-Pod (PingOfDeath)", attack_flag: 1, attack_map: 1, level: 14, label: "DDoS" },
    { flow_id: "KDD-SATAN-06", packet_rate: 180.0, byte_rate: 11700.0, avg_packet_size: 65.0, duration_sec: 3.0, packet_count: 540, byte_count: 35100, ip_proto: 6, src_port: 60192, dst_port: 21, protocol_type: "tcp", service: "other", flag: "REJ", src_bytes: 0, dst_bytes: 0, count: 85, srv_count: 8, attack: "satan", attack_type: "NSL-Satan (Scan)", attack_flag: 1, attack_map: 2, level: 15, label: "DDoS" },
    { flow_id: "KDD-NORMAL-07", packet_rate: 1.5, byte_rate: 675.0, avg_packet_size: 450.0, duration_sec: 45.0, packet_count: 67, byte_count: 30150, ip_proto: 17, src_port: 58210, dst_port: 53, protocol_type: "udp", service: "domain_u", flag: "SF", src_bytes: 142, dst_bytes: 310, count: 2, srv_count: 2, attack: "normal", attack_type: "Normal", attack_flag: 0, attack_map: 0, level: 21, label: "NORMAL" }
  ]
};

export const INITIAL_FEATURE_IMPORTANCE: FeatureImportanceItem[] = [
  {
    feature: "packet_rate",
    importance_pct: 36.4,
    f_score: 1450.8,
    justification: "Primary volumetric flood signature across CIC-DDoS2019 and SDN flow telemetry (hundreds of packets/sec vs low normal rate)."
  },
  {
    feature: "avg_packet_size",
    importance_pct: 23.1,
    f_score: 912.4,
    justification: "DDoS packets are small uniform payloads (64-128 bytes) vs legitimate rich web payloads."
  },
  {
    feature: "byte_rate",
    importance_pct: 17.5,
    f_score: 760.1,
    justification: "Captures link bandwidth exhaustion in both SDN switches and backbone links."
  },
  {
    feature: "duration_sec",
    importance_pct: 9.2,
    f_score: 382.5,
    justification: "Short burst lifespans before flow table rules or ephemeral sockets expire."
  },
  {
    feature: "packet_count",
    importance_pct: 6.3,
    f_score: 265.0,
    justification: "Cumulative packet volume accumulated per active flow table entry."
  },
  {
    feature: "ip_proto",
    importance_pct: 3.8,
    f_score: 148.2,
    justification: "L4 protocol distribution (UDP reflection, DNS, LDAP, ICMP vs TCP sessions)."
  },
  {
    feature: "byte_count",
    importance_pct: 2.1,
    f_score: 92.6,
    justification: "Total cumulative session byte volume."
  },
  {
    feature: "dst_port",
    importance_pct: 1.1,
    f_score: 40.5,
    justification: "Target service port concentration (80, 443, 8080, 53, 389)."
  },
  {
    feature: "src_port",
    importance_pct: 0.5,
    f_score: 16.2,
    justification: "Ephemeral source port randomization indicator."
  }
];

export const CROSS_DATASET_COMPARISON = [
  {
    model: "Decision Tree",
    cic_acc: 100.0,
    cic_f1: 100.0,
    caida_acc: 99.75,
    caida_f1: 99.76,
    nsl_acc: 100.0,
    nsl_f1: 100.0,
    sdn_acc: 99.75,
    sdn_f1: 99.77,
    avg_f1: 99.88
  },
  {
    model: "Random Forest",
    cic_acc: 100.0,
    cic_f1: 100.0,
    caida_acc: 100.0,
    caida_f1: 100.0,
    nsl_acc: 100.0,
    nsl_f1: 100.0,
    sdn_acc: 100.0,
    sdn_f1: 100.0,
    avg_f1: 100.0
  },
  {
    model: "KNN",
    cic_acc: 99.40,
    cic_f1: 99.51,
    caida_acc: 100.0,
    caida_f1: 100.0,
    nsl_acc: 99.60,
    nsl_f1: 99.63,
    sdn_acc: 99.75,
    sdn_f1: 99.77,
    avg_f1: 99.73
  },
  {
    model: "Voting Ensemble",
    cic_acc: 100.0,
    cic_f1: 100.0,
    caida_acc: 100.0,
    caida_f1: 100.0,
    nsl_acc: 100.0,
    nsl_f1: 100.0,
    sdn_acc: 100.0,
    sdn_f1: 100.0,
    avg_f1: 100.0
  }
];
