import { useState } from 'react';
import { RefreshCw, StopCircle, Brain, ArrowRight } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import { UI_TEXT } from '../lib/i18n.ts';
import type { AppLanguage, DashboardPayload, NavModule, Project } from '../types.ts';
import { SeverityIndicator, StatusIndicator } from './SeverityText.tsx';

interface Props {
  dashboard: DashboardPayload | null;
  loading: boolean;
  error: string;
  activeProject: Project | null;
  lang?: AppLanguage;
  onRefresh: () => void;
  onNavigate: (mod: NavModule) => void;
}

export function DashboardModule({
  dashboard,
  loading,
  error,
  activeProject,
  lang = 'en',
  onRefresh,
  onNavigate,
}: Props) {
  const t = UI_TEXT[lang];
  const [aiInsights, setAiInsights] = useState<{
    strategicInsights: string[];
    prioritizedOrder: Array<{ vulnerabilityId: number; title: string; priorityRank: number; rationale: string }>;
  } | null>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState('');

  const handleRunInsights = async () => {
    if (!activeProject) return;
    setAiLoading(true);
    setAiError('');
    try {
      const resp = await authFetch('/api/ai/correlate', {
        method: 'POST',
        body: JSON.stringify({ projectId: activeProject.id, language: lang }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'AI insights failed');
      setAiInsights(data.correlation);
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Failed to generate AI insights');
    } finally {
      setAiLoading(false);
    }
  };

  const handleCancelScan = async (scanId: number) => {
    try {
      await authFetch(`/api/scans/${scanId}/cancel`, { method: 'POST' });
      onRefresh();
    } catch {
      // handled on refresh
    }
  };

  if (loading && !dashboard) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {Array.from({ length: 8 }).map((_, i) => (
            <div key={i} className="h-24 rounded-lg bg-[#111827] border border-slate-800 animate-pulse" />
          ))}
        </div>
        <div className="h-64 rounded-lg bg-[#111827] border border-slate-800 animate-pulse" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-6 rounded-lg bg-red-950/30 border border-red-800 text-sm text-red-300 flex items-center justify-between">
        <span>{error}</span>
        <button
          onClick={onRefresh}
          className="px-3 py-1.5 rounded-md bg-red-900/50 hover:bg-red-900 text-white text-xs font-medium cursor-pointer"
        >
          Retry
        </button>
      </div>
    );
  }

  const s = dashboard?.stats ?? {
    totalProjects: 0,
    authorizedTargets: 0,
    registeredAssets: 0,
    activeScans: 0,
    completedScans: 0,
    totalScans: 0,
    criticalVulns: 0,
    highVulns: 0,
    mediumVulns: 0,
    lowVulns: 0,
    infoVulns: 0,
    falsePositives: 0,
    falsePositiveRate: 0,
    remediatedVulns: 0,
    remediationProgress: 0,
    totalFindings: 0,
  };

  const severityTotal = Math.max(s.criticalVulns + s.highVulns + s.mediumVulns + s.lowVulns, 1);
  const severityRows = [
    { label: 'Critical', count: s.criticalVulns, bar: 'bg-red-500' },
    { label: 'High', count: s.highVulns, bar: 'bg-orange-500' },
    { label: 'Medium', count: s.mediumVulns, bar: 'bg-amber-500' },
    { label: 'Low', count: s.lowVulns, bar: 'bg-blue-500' },
  ];

  const moduleEntries = Object.entries(dashboard?.moduleBreakdown ?? {}).sort((a, b) => b[1] - a[1]);
  const maxModuleCount = Math.max(...moduleEntries.map(([, c]) => c), 1);

  return (
    <div className="space-y-6">
      {/* Header Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-white">{t.dashTitle}</h1>
          <p className="text-sm text-slate-400 mt-1">
            {activeProject
              ? t.dashSubScoped(activeProject.name, activeProject.organization)
              : t.dashSubAll}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={onRefresh}
            className="px-3.5 py-2 rounded-lg bg-[#111827] hover:bg-slate-800 border border-slate-800 text-xs font-medium text-slate-200 inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>{t.refreshTelemetry}</span>
          </button>
          {s.totalProjects === 0 ? (
            <button
              onClick={() => onNavigate('projects')}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white cursor-pointer whitespace-nowrap"
            >
              {t.createFirstProject}
            </button>
          ) : (
            <button
              onClick={() => onNavigate('web-security')}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white cursor-pointer whitespace-nowrap"
            >
              {t.launchAssessment}
            </button>
          )}
        </div>
      </div>

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">{t.securityProjects}</div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-white">{s.totalProjects}</div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums">
            {s.authorizedTargets} {lang === 'ar' ? 'أهداف مصرحة' : 'authorized targets'} · {s.registeredAssets}{' '}
            {lang === 'ar' ? 'أصول' : 'assets'}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">{t.assessmentScans}</div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-white">{s.completedScans}</div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums">
            {s.activeScans} {lang === 'ar' ? 'نشط' : 'active'} · {s.totalScans} {lang === 'ar' ? 'إجمالي' : 'total runs'}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">{t.remediationProgress}</div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-emerald-400">
            {s.remediationProgress}%
          </div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums">
            {s.remediatedVulns} {lang === 'ar' ? 'مُعالجة' : 'resolved'} · {s.totalFindings}{' '}
            {lang === 'ar' ? 'إجمالي النتائج' : 'total findings'}
          </div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">{t.falsePositives}</div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-200">{s.falsePositives}</div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums">
            {s.falsePositiveRate}% {lang === 'ar' ? 'معدل الإنذارات الكاذبة' : 'false-positive rate'}
          </div>
        </div>
      </div>

      {/* Severity Counts Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 flex items-center justify-between">
          <div>
            <div className="text-xs text-red-400 font-medium">Critical</div>
            <div className="text-xl font-bold font-mono tabular-nums text-white mt-1">{s.criticalVulns}</div>
          </div>
          <span className="text-xs font-mono text-slate-500 tabular-nums">CVSS 9.0–10</span>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 flex items-center justify-between">
          <div>
            <div className="text-xs text-orange-400 font-medium">High</div>
            <div className="text-xl font-bold font-mono tabular-nums text-white mt-1">{s.highVulns}</div>
          </div>
          <span className="text-xs font-mono text-slate-500 tabular-nums">CVSS 7.0–8.9</span>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 flex items-center justify-between">
          <div>
            <div className="text-xs text-amber-400 font-medium">Medium</div>
            <div className="text-xl font-bold font-mono tabular-nums text-white mt-1">{s.mediumVulns}</div>
          </div>
          <span className="text-xs font-mono text-slate-500 tabular-nums">CVSS 4.0–6.9</span>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 flex items-center justify-between">
          <div>
            <div className="text-xs text-blue-400 font-medium">Low</div>
            <div className="text-xl font-bold font-mono tabular-nums text-white mt-1">{s.lowVulns}</div>
          </div>
          <span className="text-xs font-mono text-slate-500 tabular-nums">CVSS 0.1–3.9</span>
        </div>
      </div>

      {/* Charts + AI Security Insights */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-4 bg-[#111827] border border-slate-800 rounded-lg p-5">
          <h2 className="font-display text-sm font-semibold text-white mb-4">{t.openSeverityDist}</h2>
          <div className="space-y-4">
            {severityRows.map((row) => {
              const pct = s.totalFindings > 0 ? Math.round((row.count / severityTotal) * 100) : 0;
              return (
                <div key={row.label}>
                  <div className="flex items-center justify-between text-xs mb-1.5">
                    <span className="text-slate-300">{row.label}</span>
                    <span className="font-mono tabular-nums text-slate-400">
                      {row.count} ({pct}%)
                    </span>
                  </div>
                  <div className="h-2 w-full bg-slate-900 rounded-sm overflow-hidden">
                    <div className={`h-full ${row.bar}`} style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="lg:col-span-4 bg-[#111827] border border-slate-800 rounded-lg p-5">
          <h2 className="font-display text-sm font-semibold text-white mb-4">{t.findingsByDomain}</h2>
          {moduleEntries.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">
              {lang === 'ar'
                ? 'لا توجد نتائج مسجلة بعد. شغّل فحص الويب أو API أو الشبكة لعرض الإحصائيات.'
                : 'No findings recorded yet. Run a Web, API, Network, or Static assessment to populate domain metrics.'}
            </div>
          ) : (
            <div className="space-y-3">
              {moduleEntries.map(([mod, count]) => (
                <div key={mod}>
                  <div className="flex items-center justify-between text-xs mb-1">
                    <span className="text-slate-300 truncate">{mod}</span>
                    <span className="font-mono tabular-nums text-slate-300">{count}</span>
                  </div>
                  <div className="h-2 w-full bg-slate-900 rounded-sm overflow-hidden">
                    <div
                      className="h-full bg-blue-500"
                      style={{ width: `${Math.round((count / maxModuleCount) * 100)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-4 bg-[#111827] border border-slate-800 rounded-lg p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <h2 className="font-display text-sm font-semibold text-white">{t.aiSecurityInsights}</h2>
              <Brain className="w-4 h-4 text-blue-400" />
            </div>
            {aiError && <p className="text-xs text-red-400 mb-3">{aiError}</p>}
            {aiInsights ? (
              <div className="space-y-3 text-xs text-slate-300">
                {aiInsights.strategicInsights.slice(0, 3).map((ins, i) => (
                  <p key={i} className="leading-relaxed border-b border-slate-800/80 pb-2 last:border-b-0">
                    {ins}
                  </p>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-400 leading-relaxed">
                {activeProject
                  ? lang === 'ar'
                    ? `حلّل نتائج "${activeProject.name}" لاكتشاف التكرارات والإنذارات الكاذبة وترتيب أولويات الإصلاح.`
                    : `Analyze findings in "${activeProject.name}" to identify cross-scanner duplicates, false-positive candidates, and top remediation priorities.`
                  : lang === 'ar'
                    ? 'اختر مشروعاً نشطاً من الأعلى لتوليد تحليلات الذكاء الاصطناعي.'
                    : 'Select an active project in the header to generate AI correlation and prioritization insights.'}
              </p>
            )}
          </div>
          <div className="pt-4 mt-4 border-t border-slate-800 flex items-center justify-between gap-2">
            <button
              onClick={handleRunInsights}
              disabled={!activeProject || aiLoading || s.totalFindings === 0}
              className="px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer whitespace-nowrap"
            >
              {aiLoading ? t.analyzing : t.correlateFindings}
            </button>
            <button
              onClick={() => onNavigate('ai-assistant')}
              className="text-xs text-blue-400 hover:text-blue-300 inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
            >
              <span>{t.openAssistant}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Recent Scans & Recent Vulnerabilities */}
      <div className="grid lg:grid-cols-2 gap-6">
        <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
            <h2 className="font-display text-sm font-semibold text-white">Recent Scans</h2>
            <span className="text-xs text-slate-500 font-mono tabular-nums">
              {(dashboard?.recentScans ?? []).length} entries
            </span>
          </div>
          {(dashboard?.recentScans ?? []).length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500">
              No assessment scans executed yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Module</th>
                    <th className="py-2.5 px-4 font-medium">Target</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                    <th className="py-2.5 px-4 font-medium text-right">Findings</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-xs">
                  {dashboard?.recentScans.map((scan) => (
                    <tr key={scan.id} className="hover:bg-slate-900/50">
                      <td className="py-2.5 px-4 text-slate-200 whitespace-nowrap">{scan.module}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-300 max-w-[180px] truncate">{scan.target}</td>
                      <td className="py-2.5 px-4">
                        <div className="flex items-center gap-2">
                          <StatusIndicator status={scan.status} />
                          {scan.status === 'Running' && (
                            <button
                              onClick={() => handleCancelScan(scan.id)}
                              title="Emergency cancel scan"
                              className="text-red-400 hover:text-red-300 cursor-pointer"
                            >
                              <StopCircle className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-300">
                        {scan.findingsCount}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
            <h2 className="font-display text-sm font-semibold text-white">Recent Security Activities</h2>
            <button
              onClick={() => onNavigate('vulnerabilities')}
              className="text-xs text-blue-400 hover:text-blue-300 cursor-pointer"
            >
              View All Findings
            </button>
          </div>
          {(dashboard?.recentActivities ?? []).length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500">
              Audit activity will appear as users manage scopes, run scans, and triage findings.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/70">
              {dashboard?.recentActivities.slice(0, 7).map((act) => (
                <div key={act.id} className="px-4 py-2.5 flex items-center justify-between gap-4 text-xs">
                  <div className="min-w-0">
                    <div className="text-slate-200 font-medium truncate">
                      {act.action.replace(/_/g, ' ')} · {act.resourceType}
                    </div>
                    <div className="text-slate-500 truncate">{act.userEmail}</div>
                  </div>
                  <div className="font-mono text-[11px] text-slate-500 whitespace-nowrap tabular-nums">
                    {new Date(act.createdAt).toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Recent Vulnerabilities Preview */}
      {(dashboard?.recentVulnerabilities ?? []).length > 0 && (
        <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
            <h2 className="font-display text-sm font-semibold text-white">Latest Discovered Vulnerabilities</h2>
            <button
              onClick={() => onNavigate('vulnerabilities')}
              className="text-xs text-blue-400 hover:text-blue-300 cursor-pointer"
            >
              Manage Vulnerabilities
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Severity</th>
                  <th className="py-2.5 px-4 font-medium">Title</th>
                  <th className="py-2.5 px-4 font-medium">Affected Asset</th>
                  <th className="py-2.5 px-4 font-medium">Source Tool</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">CVSS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs">
                {dashboard?.recentVulnerabilities.map((v) => (
                  <tr
                    key={v.id}
                    onClick={() => onNavigate('vulnerabilities')}
                    className="hover:bg-slate-900/50 cursor-pointer"
                  >
                    <td className="py-2.5 px-4">
                      <SeverityIndicator severity={v.severity} />
                    </td>
                    <td className="py-2.5 px-4 text-slate-200 font-medium max-w-xs truncate">{v.title}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-400 max-w-[200px] truncate">{v.affectedAsset}</td>
                    <td className="py-2.5 px-4 text-slate-400 whitespace-nowrap">{v.sourceTool}</td>
                    <td className="py-2.5 px-4">
                      <StatusIndicator status={v.status} />
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-300">{v.cvssScore}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
