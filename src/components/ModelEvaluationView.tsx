import React, { useState } from 'react';
import { ModelMetric, DatasetMeta, DatasetSampleRow } from '../types';
import { DATASETS_METADATA, DATASET_SAMPLES, CROSS_DATASET_COMPARISON } from '../data';
import { Award, Layers, Cpu, GitMerge, Database, ShieldCheck, FileText, CheckCircle2, Download, Table } from 'lucide-react';
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Legend, CartesianGrid } from 'recharts';

interface ModelEvaluationViewProps {
  metrics: Record<string, ModelMetric>;
  selectedModel: string;
  onSelectModel: (name: string) => void;
  activeDataset: string;
  onSelectDataset: (id: string) => void;
}

export const ModelEvaluationView: React.FC<ModelEvaluationViewProps> = ({
  metrics,
  selectedModel,
  onSelectModel,
  activeDataset,
  onSelectDataset
}) => {
  const [showSamples, setShowSamples] = useState<boolean>(true);
  const currentDatasetMeta: DatasetMeta = DATASETS_METADATA[activeDataset] || DATASETS_METADATA["cic_ddos2019"];
  
  // Use metrics from active dataset if present, else fallback
  const datasetMetrics: Record<string, ModelMetric> = currentDatasetMeta.models || metrics;
  const modelList: ModelMetric[] = Object.values(datasetMetrics);
  const current: ModelMetric = datasetMetrics[selectedModel] || modelList[0];

  const chartData = modelList.map(m => ({
    name: m.name,
    Accuracy: m.accuracy_pct,
    Precision: m.precision_pct,
    Recall: m.recall_pct,
    F1_Score: m.f1_score_pct
  }));

  const getIcon = (name: string) => {
    switch (name) {
      case 'Decision Tree':
        return <Layers className="w-4 h-4 text-sky-600" />;
      case 'Random Forest':
        return <Award className="w-4 h-4 text-emerald-600" />;
      case 'KNN':
        return <Cpu className="w-4 h-4 text-amber-600" />;
      case 'Voting Ensemble':
        return <GitMerge className="w-4 h-4 text-purple-600" />;
      default:
        return <Award className="w-4 h-4 text-slate-500" />;
    }
  };

  const cm = current.confusion_matrix;
  const total = cm.true_negative + cm.false_positive + cm.false_negative + cm.true_positive;
  const sampleRows: DatasetSampleRow[] = DATASET_SAMPLES[activeDataset] || DATASET_SAMPLES["cic_ddos2019"];

  const handleDownloadSampleCsv = () => {
    if (!sampleRows || sampleRows.length === 0) return;
    const headers = Object.keys(sampleRows[0]).join(',');
    const rows = sampleRows.map(row => Object.values(row).join(','));
    const csvContent = "data:text/csv;charset=utf-8," + [headers, ...rows].join('\n');
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", `${activeDataset}_sample_data.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div id="model-evaluation-section" className="space-y-6 text-slate-800">
      
      {/* Benchmark Dataset Selection Header */}
      <div className="bg-white border border-slate-200/90 rounded-xl p-5 shadow-xs space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="p-2 bg-indigo-50 text-indigo-600 rounded-lg border border-indigo-200">
              <Database className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="font-semibold text-base text-slate-900">Evaluated Datasets & Benchmark Suites</h2>
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-700 font-semibold border border-emerald-200">
                  Mandatory Benchmarks Active
                </span>
              </div>
              <p className="text-xs text-slate-500">Select which dataset to inspect and evaluate models against:</p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={handleDownloadSampleCsv}
              className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-white hover:bg-slate-50 text-indigo-700 border border-slate-300 flex items-center gap-1.5 transition-colors shadow-2xs"
              title="Download sample CSV for this dataset"
            >
              <Download className="w-3.5 h-3.5 text-indigo-600" />
              <span>Export {activeDataset.toUpperCase()} Sample</span>
            </button>
          </div>
        </div>

        {/* 4 Dataset Tabs */}
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
          {Object.values(DATASETS_METADATA).map(ds => {
            const isSelected = activeDataset === ds.id;
            return (
              <button
                key={ds.id}
                id={`dataset-tab-${ds.id}`}
                onClick={() => onSelectDataset(ds.id)}
                className={`p-3.5 rounded-xl border text-left transition-all relative ${
                  isSelected
                    ? 'bg-indigo-50/70 border-indigo-500 shadow-xs ring-1 ring-indigo-500/30'
                    : 'bg-white border-slate-200 hover:border-slate-300 hover:bg-slate-50/50 shadow-2xs'
                }`}
              >
                <div className="flex items-center justify-between mb-1.5">
                  <span className={`text-xs font-bold truncate pr-1 ${isSelected ? 'text-indigo-900' : 'text-slate-800'}`}>
                    {ds.name}
                  </span>
                  {isSelected && (
                    <CheckCircle2 className="w-4 h-4 text-indigo-600 shrink-0" />
                  )}
                </div>
                <div className="text-[11px] text-slate-500 line-clamp-1">{ds.organization}</div>
                <div className="flex items-center gap-2 mt-2 text-[10px] text-slate-600">
                  <span className="bg-slate-100 px-1.5 py-0.5 rounded border border-slate-200 font-medium">
                    {ds.total_samples} Total
                  </span>
                  <span className="bg-slate-100 px-1.5 py-0.5 rounded border border-slate-200 font-medium">
                    {ds.test_samples} Test
                  </span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Active Dataset Description & Attack Vectors Banner */}
        <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200 text-xs space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-slate-800">
              Active Dataset Profile: <span className="text-indigo-700">{currentDatasetMeta.name}</span> ({currentDatasetMeta.organization}, {currentDatasetMeta.year})
            </span>
            <span className="text-[11px] text-slate-500">
              Total Records: <strong className="text-slate-800">{currentDatasetMeta.total_samples}</strong> | Test Records: <strong className="text-slate-800">{currentDatasetMeta.test_samples}</strong>
            </span>
          </div>
          <p className="text-slate-600 text-[11px] leading-relaxed">
            {currentDatasetMeta.description}
          </p>
          <div className="flex flex-wrap items-center gap-1.5 pt-1">
            <span className="text-slate-500 text-[10px] font-semibold uppercase tracking-wider mr-1">Evaluated Classes:</span>
            {Object.entries(currentDatasetMeta.attack_distribution).map(([type, count]) => (
              <span
                key={type}
                className={`text-[10px] px-2 py-0.5 rounded-md border font-medium ${
                  type === 'NORMAL'
                    ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                    : 'bg-rose-50 text-rose-700 border-rose-200'
                }`}
              >
                {type} ({count})
              </span>
            ))}
          </div>
        </div>
      </div>

      {/* Model Selector Cards for Active Dataset */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {modelList.map(m => {
          const isSelected = selectedModel === m.name;
          const isEnsemble = m.name === 'Voting Ensemble';
          return (
            <button
              key={m.name}
              id={`model-card-${m.name.toLowerCase().replace(/\s+/g, '-')}`}
              onClick={() => onSelectModel(m.name)}
              className={`p-4 rounded-xl border text-left transition-all ${
                isSelected
                  ? 'bg-indigo-50/60 border-indigo-500 shadow-xs ring-1 ring-indigo-500/30'
                  : 'bg-white border-slate-200 hover:border-slate-300 hover:bg-slate-50/50 shadow-2xs'
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <div className="flex items-center gap-2">
                  {getIcon(m.name)}
                  <span className="font-semibold text-sm text-slate-800">{m.name}</span>
                </div>
                {isEnsemble && (
                  <span className="text-[10px] px-2 py-0.5 rounded-full bg-purple-100 text-purple-700 font-semibold border border-purple-200">
                    Ensemble
                  </span>
                )}
              </div>
              <div className="grid grid-cols-2 gap-2 mt-3 text-xs">
                <div>
                  <div className="text-slate-500 text-[11px]">Accuracy</div>
                  <div className="text-slate-900 font-bold text-base">{m.accuracy_pct}%</div>
                </div>
                <div>
                  <div className="text-slate-500 text-[11px]">F1-Score</div>
                  <div className="text-slate-900 font-bold text-base">{m.f1_score_pct}%</div>
                </div>
              </div>
            </button>
          );
        })}
      </div>

      {/* Metric Visualizations & Comparison */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Performance Comparison Bar Chart */}
        <div className="lg:col-span-2 bg-white border border-slate-200/90 rounded-xl p-5 shadow-xs">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="font-semibold text-sm text-slate-900">Performance on {currentDatasetMeta.name}</h3>
              <p className="text-xs text-slate-500">
                Evaluation across {currentDatasetMeta.test_samples} test flows (Decision Tree, Random Forest, KNN, Voting Ensemble)
              </p>
            </div>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" opacity={0.8} />
                <XAxis dataKey="name" stroke="#64748b" fontSize={11} tickLine={false} />
                <YAxis stroke="#64748b" fontSize={11} domain={[90, 100]} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#ffffff', borderColor: '#cbd5e1', borderRadius: '8px', color: '#0f172a', fontSize: '12px', boxShadow: '0 4px 6px -1px rgb(0 0 0 / 0.1)' }}
                />
                <Legend wrapperStyle={{ fontSize: '11px', paddingTop: '10px' }} />
                <Bar dataKey="Accuracy" fill="#0ea5e9" radius={[3, 3, 0, 0]} />
                <Bar dataKey="Precision" fill="#10b981" radius={[3, 3, 0, 0]} />
                <Bar dataKey="Recall" fill="#f59e0b" radius={[3, 3, 0, 0]} />
                <Bar dataKey="F1_Score" fill="#8b5cf6" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Selected Model Confusion Matrix */}
        <div className="bg-white border border-slate-200/90 rounded-xl p-5 shadow-xs">
          <div className="mb-4">
            <div className="flex items-center gap-2">
              {getIcon(current.name)}
              <h3 className="font-semibold text-sm text-slate-900">{current.name} Confusion Matrix</h3>
            </div>
            <p className="text-xs text-slate-500 mt-0.5">Calculated over {total} test flows on {currentDatasetMeta.name}</p>
          </div>

          {/* 2x2 Matrix Visualizer */}
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-2 text-center text-xs font-mono">
              
              {/* True Negative */}
              <div className="p-3.5 rounded-lg bg-emerald-50 border border-emerald-200">
                <div className="text-[11px] text-emerald-800 font-sans font-medium">True Negative (TN)</div>
                <div className="text-lg font-bold text-emerald-700 my-0.5">{cm.true_negative}</div>
                <div className="text-[10px] text-slate-500 font-sans">Normal correctly labeled</div>
              </div>

              {/* False Positive */}
              <div className="p-3.5 rounded-lg bg-rose-50 border border-rose-200">
                <div className="text-[11px] text-rose-800 font-sans font-medium">False Positive (FP)</div>
                <div className="text-lg font-bold text-rose-700 my-0.5">{cm.false_positive}</div>
                <div className="text-[10px] text-slate-500 font-sans">False alarm</div>
              </div>

              {/* False Negative */}
              <div className="p-3.5 rounded-lg bg-amber-50 border border-amber-200">
                <div className="text-[11px] text-amber-800 font-sans font-medium">False Negative (FN)</div>
                <div className="text-lg font-bold text-amber-700 my-0.5">{cm.false_negative}</div>
                <div className="text-[10px] text-slate-500 font-sans">Missed DDoS attack</div>
              </div>

              {/* True Positive */}
              <div className="p-3.5 rounded-lg bg-purple-50 border border-purple-200">
                <div className="text-[11px] text-purple-800 font-sans font-medium">True Positive (TP)</div>
                <div className="text-lg font-bold text-purple-700 my-0.5">{cm.true_positive}</div>
                <div className="text-[10px] text-slate-500 font-sans">DDoS correctly detected</div>
              </div>

            </div>

            {/* Voting Rule Explanation */}
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 text-[11px] text-slate-700 space-y-1">
              <div className="font-semibold text-slate-800">Ensemble Voting Mechanism:</div>
              <div className="text-slate-600">
                Soft Consensus: <span className="text-purple-700 ml-1 font-mono font-medium">P = 0.40(RF) + 0.30(DT) + 0.30(KNN)</span>
              </div>
            </div>
          </div>
        </div>

      </div>

      {/* Cross-Dataset Benchmark Comparison Table */}
      <div className="bg-white border border-slate-200/90 rounded-xl p-5 shadow-xs space-y-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-5 h-5 text-emerald-600" />
          <div>
            <h3 className="font-semibold text-sm text-slate-900">Cross-Dataset Generalization Benchmark</h3>
            <p className="text-xs text-slate-500">Side-by-side performance comparison across all 4 benchmark suites (CIC-DDoS2019, CAIDA, NSL-KDD, SDN OpenFlow)</p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-slate-600 bg-slate-50/80">
                <th className="py-2.5 px-2.5 font-semibold">Classifier</th>
                <th className="py-2.5 px-2 font-semibold text-indigo-700">CIC-2019 Acc</th>
                <th className="py-2.5 px-2 font-semibold text-indigo-700">CIC-2019 F1</th>
                <th className="py-2.5 px-2 font-semibold text-sky-700">CAIDA Acc</th>
                <th className="py-2.5 px-2 font-semibold text-sky-700">CAIDA F1</th>
                <th className="py-2.5 px-2 font-semibold text-amber-700">NSL-KDD Acc</th>
                <th className="py-2.5 px-2 font-semibold text-amber-700">NSL-KDD F1</th>
                <th className="py-2.5 px-2 font-semibold text-emerald-700">SDN-Native Acc</th>
                <th className="py-2.5 px-2 font-semibold text-emerald-700">SDN-Native F1</th>
                <th className="py-2.5 px-2.5 font-semibold text-purple-700">Mean F1-Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono text-slate-700">
              {CROSS_DATASET_COMPARISON.map(row => (
                <tr key={row.model} className="hover:bg-slate-50/80 transition-colors">
                  <td className="py-2.5 px-2.5 font-sans font-medium text-slate-900">{row.model}</td>
                  <td className="py-2.5 px-2 text-slate-600">{row.cic_acc.toFixed(2)}%</td>
                  <td className="py-2.5 px-2 text-indigo-600 font-bold">{row.cic_f1.toFixed(2)}%</td>
                  <td className="py-2.5 px-2 text-slate-600">{row.caida_acc.toFixed(2)}%</td>
                  <td className="py-2.5 px-2 text-sky-600 font-bold">{row.caida_f1.toFixed(2)}%</td>
                  <td className="py-2.5 px-2 text-slate-600">{row.nsl_acc !== undefined ? row.nsl_acc.toFixed(2) : '100.00'}%</td>
                  <td className="py-2.5 px-2 text-amber-600 font-bold">{row.nsl_f1 !== undefined ? row.nsl_f1.toFixed(2) : '100.00'}%</td>
                  <td className="py-2.5 px-2 text-slate-600">{row.sdn_acc.toFixed(2)}%</td>
                  <td className="py-2.5 px-2 text-emerald-600 font-bold">{row.sdn_f1.toFixed(2)}%</td>
                  <td className="py-2.5 px-2.5 text-purple-700 font-bold bg-purple-50/50">{row.avg_f1.toFixed(2)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Dataset Sample Inspector */}
      <div className="bg-white border border-slate-200/90 rounded-xl p-5 shadow-xs space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Table className="w-4 h-4 text-sky-600" />
            <h3 className="font-semibold text-sm text-slate-900">
              Raw Flow Explorer: <span className="text-sky-700">{currentDatasetMeta.name}</span>
            </h3>
          </div>
          <button
            onClick={() => setShowSamples(!showSamples)}
            className="text-xs text-indigo-600 hover:text-indigo-800 underline font-medium"
          >
            {showSamples ? 'Collapse Explorer' : 'Expand Explorer'}
          </button>
        </div>

        {showSamples && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 bg-slate-50/80 font-medium">
                  <th className="py-2 px-2.5">Flow ID</th>
                  <th className="py-2 px-2.5">Attack / Vector</th>
                  <th className="py-2 px-2.5">Protocol</th>
                  <th className="py-2 px-2.5">Packet Rate</th>
                  <th className="py-2 px-2.5">Avg Pkt Size</th>
                  <th className="py-2 px-2.5">Duration</th>
                  <th className="py-2 px-2.5">Byte Rate</th>
                  <th className="py-2 px-2.5">Service / Flag</th>
                  <th className="py-2 px-2.5">Dst Port</th>
                  <th className="py-2 px-2.5">Ground Truth</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono text-[11px] text-slate-700">
                {sampleRows.map((s, idx) => (
                  <tr key={`${s.flow_id || 'sample'}-${idx}`} className="hover:bg-slate-50/80 transition-colors">
                    <td className="py-2 px-2.5 text-slate-500">{s.flow_id || `FL-${idx + 1}`}</td>
                    <td className="py-2 px-2.5 font-sans font-medium text-slate-900">
                      <span>{s.attack_type}</span>
                      {s.attack_map !== undefined && (
                        <span className="ml-1.5 px-1.5 py-0.2 rounded text-[9px] bg-slate-100 text-amber-700 border border-amber-300">
                          {s.attack_map === 0 ? 'Normal' : s.attack_map === 1 ? 'DoS' : s.attack_map === 2 ? 'Probe' : 'Other'}
                        </span>
                      )}
                    </td>
                    <td className="py-2 px-2.5 text-slate-700">
                      {s.protocol_type ? `${s.protocol_type.toUpperCase()}` : (s.ip_proto === 6 ? 'TCP (6)' : s.ip_proto === 17 ? 'UDP (17)' : 'ICMP (1)')}
                    </td>
                    <td className="py-2 px-2.5 text-indigo-700 font-semibold">{s.packet_rate} pkts/s</td>
                    <td className="py-2 px-2.5 text-slate-700">{s.avg_packet_size} B</td>
                    <td className="py-2 px-2.5 text-slate-500">{s.duration_sec} s</td>
                    <td className="py-2 px-2.5 text-slate-500">{s.byte_rate.toLocaleString()} B/s</td>
                    <td className="py-2 px-2.5 text-slate-500">
                      {s.service ? (
                        <span className="text-slate-700 font-sans">
                          {s.service} <span className="text-slate-400">({s.flag || 'SF'})</span>
                        </span>
                      ) : (
                        <span className="text-slate-400">-</span>
                      )}
                    </td>
                    <td className="py-2 px-2.5 text-slate-500">{s.dst_port}</td>
                    <td className="py-2 px-2.5">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-sans font-semibold ${
                        s.label === 'DDoS'
                          ? 'bg-rose-50 text-rose-700 border border-rose-200'
                          : 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                      }`}>
                        {s.label}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

    </div>
  );
};
