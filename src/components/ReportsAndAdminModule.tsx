import React, { useEffect, useState } from 'react';
import { FileText, Plug, Settings, Download, Upload, CheckCircle2, XCircle, Smartphone } from 'lucide-react';
import { jsPDF } from 'jspdf';
import { authFetch } from '../lib/firebase.ts';
import { UI_TEXT } from '../lib/i18n.ts';
import type {
  AppLanguage,
  AuditLogEntry,
  NavModule,
  Project,
  SecurityReport,
  ToolAdapterStatus,
  UserProfile,
  UserRole,
} from '../types.ts';

interface Props {
  mode: Extract<NavModule, 'reports' | 'integrations' | 'settings'>;
  activeProject: Project | null;
  currentUser: UserProfile;
  lang?: AppLanguage;
  onRefreshDashboard: () => void;
  onRefreshUser: () => void;
}

export function ReportsAndAdminModule({
  mode,
  activeProject,
  currentUser,
  lang = 'en',
  onRefreshDashboard,
  onRefreshUser,
}: Props) {
  const t = UI_TEXT[lang];
  // Reports state
  const [reports, setReports] = useState<SecurityReport[]>([]);
  const [reportTitle, setReportTitle] = useState('Executive & Technical Security Assessment');
  const [reportType, setReportType] = useState('Technical');
  const [includeAiSummary, setIncludeAiSummary] = useState(true);
  const [generating, setGenerating] = useState(false);

  // Integrations state
  const [tools, setTools] = useState<ToolAdapterStatus[]>([]);
  const [importFormat, setImportFormat] = useState<'nuclei' | 'zap' | 'burp_xml' | 'nmap_xml' | 'semgrep'>('nuclei');
  const [importContent, setImportContent] = useState('');
  const [importStatus, setImportStatus] = useState('');
  const [zapUrl, setZapUrl] = useState('http://127.0.0.1:8080');
  const [mobsfUrl, setMobsfUrl] = useState('http://127.0.0.1:8000');

  // Settings & Audit Logs state
  const [teamUsers, setTeamUsers] = useState<UserProfile[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [displayName, setDisplayName] = useState(currentUser.displayName);
  const [mfaEnabled, setMfaEnabled] = useState(currentUser.mfaEnabled);
  const [error, setError] = useState('');
  const [savedNotice, setSavedNotice] = useState('');

  const loadData = async () => {
    try {
      if (mode === 'reports') {
        const url = activeProject ? `/api/reports?projectId=${activeProject.id}` : '/api/reports';
        const r = await authFetch(url);
        const d = await r.json();
        if (r.ok) setReports(d.reports ?? []);
      } else if (mode === 'integrations') {
        const r = await authFetch('/api/integrations');
        const d = await r.json();
        if (r.ok) setTools(d.tools ?? []);
      } else if (mode === 'settings') {
        const [uRes, lRes] = await Promise.all([authFetch('/api/users'), authFetch('/api/audit-logs')]);
        const uData = await uRes.json();
        const lData = await lRes.json();
        if (uRes.ok) setTeamUsers(uData.users ?? []);
        if (lRes.ok) setAuditLogs(lData.logs ?? []);
      }
    } catch {
      // handled per action
    }
  };

  useEffect(() => {
    setError('');
    setSavedNotice('');
    loadData();
  }, [mode, activeProject?.id]);

  // Report Downloads
  const downloadFile = (content: string, fileName: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportJson = (rep: SecurityReport) => {
    downloadFile(JSON.stringify(rep, null, 2), `cybermind-report-${rep.id}.json`, 'application/json');
  };

  const exportCsv = (rep: SecurityReport) => {
    const vulns = rep.contentJson?.vulnerabilities ?? [];
    const header = 'ID,Title,Severity,CVSS,CWE,Status,AffectedAsset,SourceTool,Remediation\n';
    const esc = (s: string) => `"${String(s ?? '').replace(/"/g, '""')}"`;
    const rows = vulns
      .map((v) =>
        [v.id, v.title, v.severity, v.cvssScore, v.cweId, v.status, v.affectedAsset, v.sourceTool, v.remediation]
          .map((c) => esc(String(c)))
          .join(','),
      )
      .join('\n');
    downloadFile(header + rows, `cybermind-report-${rep.id}.csv`, 'text/csv');
  };

  const exportHtml = (rep: SecurityReport) => {
    const vulns = rep.contentJson?.vulnerabilities ?? [];
    const safe = (s: string) =>
      String(s ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>${safe(rep.title)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:40px auto;padding:0 20px;color:#0f172a;line-height:1.6}h1,h2{color:#0f172a}.finding{border:1px solid #cbd5e1;border-radius:8px;padding:16px;margin:16px 0}pre{background:#f1f5f9;padding:12px;border-radius:6px;overflow-x:auto}</style>
</head><body><h1>${safe(rep.title)}</h1><p><strong>Project:</strong> ${safe(rep.contentJson?.project?.name ?? '')} (${safe(rep.contentJson?.project?.organization ?? '')})</p>
<h2>Executive Summary</h2><p>${safe(rep.executiveSummary)}</p><h2>Findings (${vulns.length})</h2>
${vulns
  .map(
    (v) =>
      `<div class="finding"><h3>[${safe(v.severity)}] ${safe(v.title)}</h3><p><strong>Asset:</strong> ${safe(v.affectedAsset)} | <strong>CVSS:</strong> ${safe(v.cvssScore)} | <strong>CWE:</strong> ${safe(v.cweId)} | <strong>Status:</strong> ${safe(v.status)}</p><p>${safe(v.description)}</p><pre>${safe(v.evidence)}</pre><p><strong>Remediation:</strong> ${safe(v.remediation)}</p></div>`,
  )
  .join('')}</body></html>`;
    downloadFile(html, `cybermind-report-${rep.id}.html`, 'text/html');
  };

  const exportPdf = (rep: SecurityReport) => {
    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    const vulns = rep.contentJson?.vulnerabilities ?? [];
    let y = 50;
    doc.setFontSize(18);
    doc.text(rep.title, 40, y);
    y += 22;
    doc.setFontSize(10);
    doc.text(
      `Project: ${rep.contentJson?.project?.name ?? 'N/A'} | Type: ${rep.reportType} | Findings: ${vulns.length}`,
      40,
      y,
    );
    y += 24;
    doc.setFontSize(12);
    doc.text('Executive Summary', 40, y);
    y += 16;
    doc.setFontSize(10);
    const summaryLines = doc.splitTextToSize(rep.executiveSummary, 515);
    doc.text(summaryLines, 40, y);
    y += summaryLines.length * 14 + 20;

    for (const v of vulns) {
      if (y > 720) {
        doc.addPage();
        y = 50;
      }
      doc.setFontSize(11);
      doc.text(`[${v.severity}] ${v.title}`, 40, y);
      y += 15;
      doc.setFontSize(9);
      doc.text(`Asset: ${v.affectedAsset} | CVSS: ${v.cvssScore} | CWE: ${v.cweId || 'N/A'} | Status: ${v.status}`, 40, y);
      y += 14;
      const remLines = doc.splitTextToSize(`Remediation: ${v.remediation}`, 515);
      doc.text(remLines, 40, y);
      y += remLines.length * 12 + 16;
    }

    doc.save(`cybermind-report-${rep.id}.pdf`);
  };

  const handleGenerateReport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProject) return;
    setGenerating(true);
    setError('');
    try {
      const resp = await authFetch('/api/reports/generate', {
        method: 'POST',
        body: JSON.stringify({
          projectId: activeProject.id,
          title: reportTitle,
          reportType,
          includeAiSummary,
          language: lang,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Report generation failed');
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Report generation failed');
    } finally {
      setGenerating(false);
    }
  };

  const handleImportToolReport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeProject) {
      setError('Select an active project before importing tool findings.');
      return;
    }
    setError('');
    setImportStatus('');
    try {
      const resp = await authFetch('/api/integrations/import', {
        method: 'POST',
        body: JSON.stringify({
          projectId: activeProject.id,
          format: importFormat,
          content: importContent,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Import failed');
      setImportStatus(`Parsed ${data.parsedCount} findings and saved ${data.savedCount} new normalized records.`);
      setImportContent('');
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Import failed');
    }
  };

  const handleSaveConnector = async (toolKey: string, displayNameStr: string, category: string, endpointUrl: string) => {
    const resp = await authFetch('/api/integrations/config', {
      method: 'POST',
      body: JSON.stringify({ toolKey, displayName: displayNameStr, category, endpointUrl, enabled: true }),
    });
    if (resp.ok) setSavedNotice(`Saved ${displayNameStr} connector configuration.`);
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    const resp = await authFetch('/api/auth/me', {
      method: 'PATCH',
      body: JSON.stringify({ displayName, mfaEnabled }),
    });
    if (resp.ok) {
      setSavedNotice('Security profile updated.');
      onRefreshUser();
    }
  };

  const handleChangeUserRole = async (userId: number, role: UserRole) => {
    const resp = await authFetch(`/api/users/${userId}/role`, {
      method: 'PATCH',
      body: JSON.stringify({ role }),
    });
    if (resp.ok) {
      setSavedNotice('User RBAC role updated.');
      await loadData();
    }
  };

  if (mode === 'reports') {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="font-display text-2xl font-bold text-white flex items-center gap-2.5">
            <FileText className="w-6 h-6 text-blue-400" />
            <span>{t.reportsTitle}</span>
          </h1>
          <p className="text-sm text-slate-400 mt-1">{t.reportsDesc}</p>
        </div>

        <form onSubmit={handleGenerateReport} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
          {error && (
            <div className="p-3 rounded-md bg-red-950/50 border border-red-800 text-xs text-red-300">{error}</div>
          )}
          <div className="grid md:grid-cols-4 gap-3">
            <input
              required
              value={reportTitle}
              onChange={(e) => setReportTitle(e.target.value)}
              placeholder="Report Title"
              className="md:col-span-2 px-3.5 py-2 rounded-lg bg-[#0B0F17] border border-slate-800 text-sm text-white"
            />
            <select
              value={reportType}
              onChange={(e) => setReportType(e.target.value)}
              className="px-3 py-2 rounded-lg bg-[#0B0F17] border border-slate-800 text-xs text-white"
            >
              <option>Technical</option>
              <option>Executive</option>
              <option>Bug Bounty</option>
              <option>Compliance</option>
            </select>
            <button
              type="submit"
              disabled={!activeProject || generating}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-medium text-white cursor-pointer whitespace-nowrap"
            >
              {generating ? t.generating : t.generateReport}
            </button>
          </div>
          <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={includeAiSummary}
              onChange={(e) => setIncludeAiSummary(e.target.checked)}
            />
            <span>Generate AI Executive Summary grounded in project findings</span>
          </label>
        </form>

        <div className="space-y-4">
          {reports.length === 0 ? (
            <div className="bg-[#111827] border border-slate-800 rounded-lg p-10 text-center text-xs text-slate-500">
              No reports generated yet.
            </div>
          ) : (
            reports.map((rep) => (
              <div key={rep.id} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h3 className="font-display text-base font-semibold text-white">{rep.title}</h3>
                    <div className="text-xs text-slate-400 mt-0.5 font-mono tabular-nums">
                      {rep.reportType} · {rep.vulnerabilityCount} findings ·{' '}
                      {new Date(rep.createdAt).toLocaleString()}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      onClick={() => exportPdf(rep)}
                      className="px-3 py-1.5 rounded bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>PDF</span>
                    </button>
                    <button
                      onClick={() => exportHtml(rep)}
                      className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer"
                    >
                      HTML
                    </button>
                    <button
                      onClick={() => exportJson(rep)}
                      className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer"
                    >
                      JSON
                    </button>
                    <button
                      onClick={() => exportCsv(rep)}
                      className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 cursor-pointer"
                    >
                      CSV
                    </button>
                  </div>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed whitespace-pre-wrap border-t border-slate-800 pt-3">
                  {rep.executiveSummary}
                </p>
              </div>
            ))
          )}
        </div>
      </div>
    );
  }

  if (mode === 'integrations') {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="font-display text-2xl font-bold text-white flex items-center gap-2.5">
            <Plug className="w-6 h-6 text-blue-400" />
            <span>Security Tool Integrations &amp; Report Ingestion</span>
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Live verification of host security binaries, external API connectors (OWASP ZAP, MobSF), and normalized report import for Nuclei, Burp Suite XML, Nmap XML, and Semgrep.
          </p>
        </div>

        {error && (
          <div className="p-3 rounded-md bg-red-950/50 border border-red-800 text-xs text-red-300">{error}</div>
        )}
        {importStatus && (
          <div className="p-3 rounded-md bg-emerald-950/40 border border-emerald-800 text-xs text-emerald-300">
            {importStatus}
          </div>
        )}
        {savedNotice && (
          <div className="p-3 rounded-md bg-blue-950/40 border border-blue-800 text-xs text-blue-300">
            {savedNotice}
          </div>
        )}

        <div className="grid lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold text-white">
              Adapter Installation &amp; Availability Status
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Tool</th>
                    <th className="py-2.5 px-4 font-medium">Category</th>
                    <th className="py-2.5 px-4 font-medium">Host Binary</th>
                    <th className="py-2.5 px-4 font-medium">Adapter Notes</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-xs">
                  {tools.map((t) => (
                    <tr key={t.toolKey}>
                      <td className="py-2.5 px-4 font-medium text-white whitespace-nowrap">{t.displayName}</td>
                      <td className="py-2.5 px-4 text-slate-400 whitespace-nowrap">{t.category}</td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        {t.installed ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            <span>{t.version}</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-slate-400">
                            <XCircle className="w-3.5 h-3.5 text-slate-500" />
                            <span>Not Installed</span>
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-slate-400">{t.notes}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="lg:col-span-5 space-y-6">
            <form onSubmit={handleImportToolReport} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-3">
              <h2 className="font-display text-sm font-semibold text-white flex items-center gap-2">
                <Upload className="w-4 h-4 text-blue-400" />
                <span>Import External Scanner Output</span>
              </h2>
              <select
                value={importFormat}
                onChange={(e) =>
                  setImportFormat(e.target.value as 'nuclei' | 'zap' | 'burp_xml' | 'nmap_xml' | 'semgrep')
                }
                className="w-full px-3 py-2 rounded bg-[#0B0F17] border border-slate-800 text-xs text-white"
              >
                <option value="nuclei">Nuclei (JSON / JSONL)</option>
                <option value="zap">OWASP ZAP (JSON Report)</option>
                <option value="burp_xml">Burp Suite Professional (XML Export)</option>
                <option value="nmap_xml">Nmap (-oX XML Output)</option>
                <option value="semgrep">Semgrep (JSON Output)</option>
              </select>
              <textarea
                required
                rows={6}
                value={importContent}
                onChange={(e) => setImportContent(e.target.value)}
                placeholder="Paste raw tool XML or JSON/JSONL output to normalize and ingest into the active project..."
                className="w-full px-3 py-2 rounded bg-[#0B0F17] border border-slate-800 font-mono text-xs text-slate-200"
              />
              <button
                type="submit"
                className="w-full py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white cursor-pointer"
              >
                Parse &amp; Ingest Findings
              </button>
            </form>

            <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-3 text-xs">
              <h2 className="font-display text-sm font-semibold text-white">External Worker API Connectors</h2>
              <div className="flex gap-2">
                <input
                  value={zapUrl}
                  onChange={(e) => setZapUrl(e.target.value)}
                  className="flex-1 px-3 py-1.5 rounded bg-[#0B0F17] border border-slate-800 font-mono text-white"
                />
                <button
                  onClick={() => handleSaveConnector('owasp_zap', 'OWASP ZAP', 'Web Security', zapUrl)}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-white cursor-pointer"
                >
                  Save ZAP
                </button>
              </div>
              <div className="flex gap-2">
                <input
                  value={mobsfUrl}
                  onChange={(e) => setMobsfUrl(e.target.value)}
                  className="flex-1 px-3 py-1.5 rounded bg-[#0B0F17] border border-slate-800 font-mono text-white"
                />
                <button
                  onClick={() => handleSaveConnector('mobsf', 'MobSF', 'Mobile Security', mobsfUrl)}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-white cursor-pointer"
                >
                  Save MobSF
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  // Settings, RBAC & Audit Logs
  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-white flex items-center gap-2.5">
          <Settings className="w-6 h-6 text-blue-400" />
          <span>Security Settings, RBAC &amp; Audit Logs</span>
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          Manage analyst profile, Role-Based Access Control (RBAC), companion mobile API access, and review immutable audit logs.
        </p>
      </div>

      {savedNotice && (
        <div className="p-3 rounded-md bg-emerald-950/40 border border-emerald-800 text-xs text-emerald-300">
          {savedNotice}
        </div>
      )}

      <div className="grid lg:grid-cols-12 gap-6">
        <form onSubmit={handleSaveProfile} className="lg:col-span-5 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
          <h2 className="font-display text-sm font-semibold text-white">Operator Profile &amp; Security</h2>
          <div className="text-xs text-slate-400">
            Email: <span className="font-mono text-slate-200">{currentUser.email}</span> · Role:{' '}
            <span className="text-blue-400 font-semibold">{currentUser.role}</span>
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Display Name</label>
            <input
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              className="w-full px-3 py-2 rounded bg-[#0B0F17] border border-slate-800 text-xs text-white"
            />
          </div>
          <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={mfaEnabled}
              onChange={(e) => setMfaEnabled(e.target.checked)}
            />
            <span>Require Multi-Factor Enforcement Flag</span>
          </label>
          <button
            type="submit"
            className="w-full py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white cursor-pointer"
          >
            Save Profile Settings
          </button>

          <div className="pt-4 border-t border-slate-800 text-xs space-y-2">
            <div className="font-semibold text-white flex items-center gap-1.5">
              <Smartphone className="w-4 h-4 text-blue-400" />
              <span>Companion Android App API</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Mobile clients authenticate via Firebase ID tokens (<span className="font-mono text-slate-300">Authorization: Bearer &lt;token&gt;</span>) against <span className="font-mono text-slate-300">/api/dashboard</span>, <span className="font-mono text-slate-300">/api/scans</span>, <span className="font-mono text-slate-300">/api/vulnerabilities</span>, and <span className="font-mono text-slate-300">/api/reports</span>. All scanning executes on the server control plane.
            </p>
          </div>
        </form>

        <div className="lg:col-span-7 bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold text-white">
            Team Role-Based Access Control (RBAC)
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Analyst</th>
                  <th className="py-2.5 px-4 font-medium">Role</th>
                  <th className="py-2.5 px-4 font-medium text-right">Last Sign-In</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs">
                {teamUsers.map((u) => (
                  <tr key={u.id}>
                    <td className="py-2.5 px-4">
                      <div className="text-white font-medium">{u.displayName}</div>
                      <div className="font-mono text-slate-400">{u.email}</div>
                    </td>
                    <td className="py-2.5 px-4">
                      {currentUser.role === 'Administrator' ? (
                        <select
                          value={u.role}
                          onChange={(e) => handleChangeUserRole(u.id, e.target.value as UserRole)}
                          className="px-2.5 py-1 rounded bg-[#0B0F17] border border-slate-800 text-xs text-white"
                        >
                          <option>Administrator</option>
                          <option>Security Analyst</option>
                          <option>Penetration Tester</option>
                          <option>Developer</option>
                          <option>Read-Only Auditor</option>
                        </select>
                      ) : (
                        <span className="text-slate-300">{u.role}</span>
                      )}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-400">
                      {u.lastLoginAt ? new Date(u.lastLoginAt).toLocaleDateString() : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Immutable Audit Log */}
      <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold text-white">
          Immutable Security Audit Log ({auditLogs.length} latest entries)
        </div>
        <div className="overflow-x-auto max-h-80">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                <th className="py-2.5 px-4 font-medium">Timestamp</th>
                <th className="py-2.5 px-4 font-medium">Operator</th>
                <th className="py-2.5 px-4 font-medium">Action</th>
                <th className="py-2.5 px-4 font-medium">Resource</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs">
              {auditLogs.map((log) => (
                <tr key={log.id}>
                  <td className="py-2 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                    {new Date(log.createdAt).toLocaleString()}
                  </td>
                  <td className="py-2 px-4 font-mono text-slate-300">{log.userEmail}</td>
                  <td className="py-2 px-4 font-mono text-blue-300">{log.action}</td>
                  <td className="py-2 px-4 font-mono text-slate-400">
                    {log.resourceType} {log.resourceId ? `#${log.resourceId}` : ''}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
