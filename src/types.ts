export interface ModelMetric {
  name: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  accuracy_pct: number;
  precision_pct: number;
  recall_pct: number;
  f1_score_pct: number;
  confusion_matrix: {
    true_negative: number;
    false_positive: number;
    false_negative: number;
    true_positive: number;
  };
  matrix_raw: number[][];
}

export interface DatasetMeta {
  id: string;
  name: string;
  organization: string;
  year: number;
  description: string;
  total_samples: number;
  test_samples: number;
  attack_distribution: Record<string, number>;
  models: Record<string, ModelMetric>;
}

export interface DatasetSampleRow {
  flow_id?: string;
  packet_rate: number;
  byte_rate: number;
  avg_packet_size: number;
  duration_sec: number;
  packet_count: number;
  byte_count: number;
  ip_proto: number;
  src_port: number;
  dst_port: number;
  attack_type: string;
  label: "NORMAL" | "DDoS";
  // NSL-KDD / KDDTest+ Specific Features from Benchmark
  protocol_type?: string;
  service?: string;
  flag?: string;
  src_bytes?: number;
  dst_bytes?: number;
  count?: number;
  srv_count?: number;
  attack?: string;
  level?: number;
  attack_flag?: number;
  attack_map?: number;
}

export interface FeatureImportanceItem {
  feature: string;
  importance_pct: number;
  f_score: number;
  justification: string;
}

export interface FlowFeatures {
  ip_src: string;
  ip_dst: string;
  ip_proto: number;
  src_port: number;
  dst_port: number;
  packet_count: number;
  byte_count: number;
  duration_sec: number;
  packet_rate: number;
  byte_rate: number;
  avg_packet_size: number;
}

export interface FlowClassification {
  prediction: string;
  label: "NORMAL" | "DDoS";
  final_classification?: "NORMAL" | "DDoS";
  is_ddos: boolean;
  confidence_pct: number;
  confidence?: string;
  dt_prediction?: string;
  dt_probability?: number;
  rf_prediction?: string;
  rf_probability?: number;
  knn_prediction?: string;
  knn_probability?: number;
  weighted_ensemble_probability?: number;
  ensemble_probability?: number;
  individual_models: {
    "Decision Tree": { prediction: string; confidence_pct: number; probability?: number; weight?: string };
    "Random Forest": { prediction: string; confidence_pct: number; probability?: number; weight?: string };
    "KNN": { prediction: string; confidence_pct: number; probability?: number; weight?: string };
  };
  voting_consensus: string;
}

export interface LiveFlowItem {
  flow_id: string;
  features: FlowFeatures;
  classification: FlowClassification;
  timestamp: string;
  source?: "LIVE_SDN" | "SIMULATED";
}

export interface SecurityAlert {
  id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  source_ip?: string;
  destination_ip?: string;
  protocol: string;
  packet_rate: string;
  byte_rate?: number;
  confidence: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  vector?: string;
  attack_type: string;
  attack_category?: string;
  target_port?: number;
  avg_packet_size?: number;
  cause_explanation: string;
  packet_fingerprint: string;
  mitigation_action: string;
  status: "ACTIVE" | "MITIGATED" | "ACKNOWLEDGED";
  recipients?: string[];
  delivery_channel?: string;
  dispatched_to_ryu?: boolean;
  dt_probability?: number;
  rf_probability?: number;
  knn_probability?: number;
  ensemble_probability?: number;
}

export interface SdnTopologyNode {
  id: string;
  label: string;
  type: "host" | "switch" | "controller";
  ip?: string;
  mac?: string;
  role?: string;
  status: "ONLINE" | "STANDBY" | "TARGET" | "ATTACKING";
}
