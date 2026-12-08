import React from 'react';
import { FeatureImportanceItem } from '../types';
import { Sliders, HelpCircle } from 'lucide-react';
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, CartesianGrid } from 'recharts';

interface FeatureImportanceViewProps {
  features: FeatureImportanceItem[];
}

export const FeatureImportanceView: React.FC<FeatureImportanceViewProps> = ({ features }) => {
  const chartData = features.map(f => ({
    name: f.feature,
    Importance: f.importance_pct,
    F_Score: f.f_score
  }));

  return (
    <div id="feature-importance-card" className="bg-white border border-slate-200/90 rounded-xl p-5 shadow-xs space-y-5 text-slate-800">
      <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200">
        <div className="flex items-center gap-2">
          <div className="p-2 bg-indigo-50 text-indigo-600 rounded-lg border border-indigo-200">
            <Sliders className="w-5 h-5" />
          </div>
          <div>
            <h3 className="font-semibold text-sm text-slate-900">Feature Selection & Importance Ranking</h3>
            <p className="text-xs text-slate-500">Random Forest Gini Impurity & ANOVA F-Statistic Analysis</p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        
        {/* Horizontal Bar Chart of Importance % */}
        <div className="lg:col-span-5 h-72">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              layout="vertical"
              data={chartData}
              margin={{ top: 5, right: 20, left: 30, bottom: 5 }}
            >
              <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" opacity={0.8} />
              <XAxis type="number" stroke="#64748b" fontSize={11} unit="%" domain={[0, 40]} />
              <YAxis dataKey="name" type="category" stroke="#475569" fontSize={11} tickLine={false} />
              <Tooltip
                contentStyle={{ backgroundColor: '#ffffff', borderColor: '#cbd5e1', borderRadius: '8px', color: '#0f172a', fontSize: '12px', boxShadow: '0 4px 6px -1px rgb(0 0 0 / 0.1)' }}
                formatter={(value: any) => [`${value}%`, 'Importance']}
              />
              <Bar dataKey="Importance" fill="#6366f1" radius={[0, 4, 4, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Academic Justifications Table */}
        <div className="lg:col-span-7 overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 bg-slate-50/80">
                <th className="py-2.5 px-3 font-semibold">Rank</th>
                <th className="py-2.5 px-3 font-semibold">Flow Feature</th>
                <th className="py-2.5 px-3 font-semibold">Importance</th>
                <th className="py-2.5 px-3 font-semibold">F-Score</th>
                <th className="py-2.5 px-3 font-semibold">Academic Justification</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 text-slate-700">
              {features.map((f, idx) => (
                <tr key={f.feature} className="hover:bg-slate-50/80 transition-colors">
                  <td className="py-2 px-3 font-mono text-slate-400 font-bold">{idx + 1}</td>
                  <td className="py-2 px-3 font-mono font-semibold text-slate-900">{f.feature}</td>
                  <td className="py-2 px-3 font-semibold text-indigo-600">{f.importance_pct}%</td>
                  <td className="py-2 px-3 font-mono text-slate-500">{f.f_score.toFixed(1)}</td>
                  <td className="py-2 px-3 text-slate-600 leading-relaxed text-[11px]">{f.justification}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

      </div>
    </div>
  );
};
