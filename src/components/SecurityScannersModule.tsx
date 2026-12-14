import React, { useEffect, useState } from 'react';
import { Globe, Radar, Bug, Network, Webhook, Play, Trash2, CheckCircle2, XCircle, Copy, Layers } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import { UI_TEXT } from '../lib/i18n.ts';
import type { ApiSpecRecord, AppLanguage, Asset, BountyProgram, NavModule, Project, ServerStack } from '../types.ts';
import { SeverityIndicator } from './SeverityText.tsx';
import { RemediationConfigPanel } from './RemediationConfigPanel.tsx';

interface Props {
  mode: Extract<
    NavModule,
    'asset-discovery' | 'web-security' | 'bug-bounty' | 'api-security' | 'network-security'
  >;
  activeProject: Project | null;
  lang?: AppLanguage;
  onRefreshDashboard: () => void;
  onNavigate: (mod: NavModule) => void;
}

const SAMPLE_OPENAPI = `{
  "openapi": "3.0.3",
  "info": { "title": "Partner Banking API", "version": "2.1.0" },
  "servers": [{ "url": "https://api.example.com/v2" }],
  "paths": {
    "/accounts/{accountId}": {
      "get": {
        "summary": "Retrieve account details",
        "parameters": [{ "name": "accountId", "in": "path", "required": true }],
        "responses": {
          "200": {
            "description": "Account object",
            "content": { "application/json": { "schema": { "properties": { "id": {}, "apiKey": {} } } } }
          }
        }
      }
    },
    "/admin/users/export": {
      "post": {
        "summary": "Export workspace user records",
        "responses": { "200": { "description": "OK" } }
      }
    }
  }
}`;

export function SecurityScannersModule({
  mode,
  activeProject,
  lang = 'en',
  onRefreshDashboard,
  onNavigate,
}: Props) {
  const t = UI_TEXT[lang];
  const [target, setTarget] = useState('');
  const [running, setRunning] = useState(false);
  const [runningFull, setRunningFull] = useState(false);
  const [error, setError] = useState('');
  const [scanOutput, setScanOutput] = useState<Record<string, unknown> | null>(null);
  const [fullOutput, setFullOutput] = useState<{
    discovery?: {
      domain?: string;
      resolvedIp?: string;
      aRecords?: string[];
      spfConfigured?: boolean;
      dmarcConfigured?: boolean;
      subdomains?: string[];
    } | null;
    web?: Record<string, unknown> | null;
    network?: {
      openPorts?: Array<{ port: number; service: string; state: string; banner: string }>;
      portsScanned?: number[];
    } | null;
    skippedMethods?: string[];
    newFindingsSaved?: number;
  } | null>(null);

  // Assets state
  const [assets, setAssets] = useState<Asset[]>([]);
  const [manualAssetId, setManualAssetId] = useState('');
  const [manualAssetType, setManualAssetType] = useState('Domain');

  // Web options
  const [checkTls, setCheckTls] = useState(true);
  const [checkPassivePaths, setCheckPassivePaths] = useState(true);
  const [checkHttpRedirect, setCheckHttpRedirect] = useState(true);

  // Network options
  const [portProfile, setPortProfile] = useState<'web' | 'common' | 'custom'>('common');
  const [customPorts, setCustomPorts] = useState('22, 80, 443, 3306, 5432, 8080');
  const [concurrency, setConcurrency] = useState(5);
  const [rateDelayMs, setRateDelayMs] = useState(40);

  // Bug Bounty state
  const [programs, setPrograms] = useState<BountyProgram[]>([]);
  const [progName, setProgName] = useState('');
  const [progPlatform, setProgPlatform] = useState('HackerOne');
  const [inScopeStr, setInScopeStr] = useState('');
  const [outScopeStr, setOutScopeStr] = useState('');
  const [bountyRange, setBountyRange] = useState('$500 - $10,000');
  const [reportDraftTitle, setReportDraftTitle] = useState('');
  const [reportDraftAsset, setReportDraftAsset] = useState('');
  const [reportDraftSteps, setReportDraftSteps] = useState('');
  const [copiedReport, setCopiedReport] = useState(false);

  // API Security state
  const [specs, setSpecs] = useState<ApiSpecRecord[]>([]);
  const [specName, setSpecName] = useState('');
  const [rawSpec, setRawSpec] = useState('');
  const [selectedSpec, setSelectedSpec] = useState<ApiSpecRecord | null>(null);

  const loadModuleData = async () => {
    if (!activeProject) return;
    try {
      if (mode === 'asset-discovery' || mode === 'network-security' || mode === 'bug-bounty') {
        const r = await authFetch(`/api/assets?projectId=${activeProject.id}`);
        const d = await r.json();
        if (r.ok) setAssets(d.assets ?? []);
      }
      if (mode === 'bug-bounty') {
        const r = await authFetch(`/api/bounty-programs?projectId=${activeProject.id}`);
        const d = await r.json();
        if (r.ok) setPrograms(d.programs ?? []);
      }
      if (mode === 'api-security') {
        const r = await authFetch(`/api/api-specs?projectId=${activeProject.id}`);
        const d = await r.json();
        if (r.ok) {
          setSpecs(d.specs ?? []);
          if ((d.specs ?? []).length > 0 && !selectedSpec) setSelectedSpec(d.specs[0]);
        }
      }
    } catch {
      // handled per request
    }
  };

  useEffect(() => {
    setError('');
    setScanOutput(null);
    setFullOutput(null);
    if (activeProject?.authorizedDomains?.[0] && !target) {
      setTarget(activeProject.authorizedDomains[0].replace(/^\*\./, ''));
    }
    loadModuleData();
  }, [mode, activeProject?.id]);

  if (!activeProject) {
    return (
      <div className="bg-[#111827] border border-slate-800 rounded-lg p-10 text-center">
        <h2 className="font-display text-lg font-semibold text-white">{t.activeProjectReq}</h2>
        <p className="text-xs text-slate-400 mt-1 mb-4">{t.activeProjectReqDesc}</p>
        <button
          onClick={() => onNavigate('projects')}
          className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white cursor-pointer"
        >
          {t.goToProjects}
        </button>
      </div>
    );
  }

  const runWebScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setFullOutput(null);
    setRunning(true);
    try {
      const resp = await authFetch('/api/scans/web', {
        method: 'POST',
        body: JSON.stringify({
          projectId: activeProject.id,
          target,
          checkTls,
          checkPassivePaths,
          checkHttpRedirect,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Web assessment failed');
      setScanOutput(data.result);
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Web assessment failed');
    } finally {
      setRunning(false);
    }
  };

  const runFullScan = async () => {
    if (!target.trim()) return;
    setError('');
    setScanOutput(null);
    setRunningFull(true);
    try {
      const resp = await authFetch('/api/scans/full', {
        method: 'POST',
        body: JSON.stringify({
          projectId: activeProject.id,
          target,
          includePortScan: true,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Full domain audit failed');
      setFullOutput(data);
      if (data.web) setScanOutput(data.web);
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Full domain audit failed');
    } finally {
      setRunningFull(false);
    }
  };

  const runDiscoveryScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setRunning(true);
    try {
      const resp = await authFetch('/api/scans/discovery', {
        method: 'POST',
        body: JSON.stringify({
          projectId: activeProject.id,
          domain: target,
          queryCtLogs: true,
          moduleName: mode === 'bug-bounty' ? 'Bug Bounty' : 'Asset Discovery',
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Asset discovery failed');
      setScanOutput(data.result);
      await loadModuleData();
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Asset discovery failed');
    } finally {
      setRunning(false);
    }
  };

  const runNetworkScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setRunning(true);
    try {
      const ports =
        portProfile === 'web'
          ? [80, 443, 8000, 8080, 8443]
          : portProfile === 'common'
            ? [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443]
            : customPorts
                .split(',')
                .map((p) => Number(p.trim()))
                .filter((p) => Number.isInteger(p) && p > 0);

      const resp = await authFetch('/api/scans/network', {
        method: 'POST',
        body: JSON.stringify({
          projectId: activeProject.id,
          target,
          ports,
          concurrency,
          rateDelayMs,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Network assessment failed');
      setScanOutput(data.result);
      await loadModuleData();
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Network assessment failed');
    } finally {
      setRunning(false);
    }
  };

  const handleAddManualAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!manualAssetId.trim()) return;
    const resp = await authFetch('/api/assets', {
      method: 'POST',
      body: JSON.stringify({
        projectId: activeProject.id,
        assetType: manualAssetType,
        identifier: manualAssetId.trim(),
      }),
    });
    if (resp.ok) {
      setManualAssetId('');
      await loadModuleData();
    }
  };

  const handleDeleteAsset = async (id: number) => {
    await authFetch(`/api/assets/${id}`, { method: 'DELETE' });
    await loadModuleData();
  };

  const handleCreateProgram = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    const resp = await authFetch('/api/bounty-programs', {
      method: 'POST',
      body: JSON.stringify({
        projectId: activeProject.id,
        programName: progName,
        platform: progPlatform,
        inScopeAssets: inScopeStr.split(',').map((s) => s.trim()).filter(Boolean),
        outOfScopeAssets: outScopeStr.split(',').map((s) => s.trim()).filter(Boolean),
        bountyRange,
      }),
    });
    if (resp.ok) {
      setProgName('');
      setInScopeStr('');
      setOutScopeStr('');
      await loadModuleData();
    }
  };

  const handleAuditApiSpec = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setRunning(true);
    try {
      const resp = await authFetch('/api/api-specs/audit', {
        method: 'POST',
        body: JSON.stringify({
          projectId: activeProject.id,
          name: specName || 'API Specification',
          rawSpec,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'API spec audit failed');
      setSelectedSpec(data.spec);
      setScanOutput(data.auditResult);
      await loadModuleData();
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'API audit failed');
    } finally {
      setRunning(false);
    }
  };

  const copyBountyTemplate = () => {
    const md = `## Summary\n${reportDraftTitle || 'Security Vulnerability Report'}\n\n## Affected Asset\n\`${reportDraftAsset || target}\`\n\n## Steps To Reproduce\n${reportDraftSteps || '1. Navigate to target endpoint.\n2. Observe unexpected security behavior.'}\n\n## Impact\nDescribe confidentiality, integrity, or availability impact within authorized scope.\n\n## Remediation\nApply input validation, least-privilege access controls, and defense-in-depth hardening.`;
    navigator.clipboard.writeText(md);
    setCopiedReport(true);
    setTimeout(() => setCopiedReport(false), 2000);
  };

  // RENDER BY MODULE
  if (mode === 'web-security') {
    const webRes = (fullOutput?.web ?? scanOutput) as {
      finalUrl?: string;
      statusCode?: number;
      responseTimeMs?: number;
      technologies?: string[];
      detectedServerStack?: ServerStack;
      tlsInfo?: {
        enabled?: boolean;
        protocol?: string;
        cipher?: string;
        authorized?: boolean;
        issuer?: string;
        daysRemaining?: number;
      };
      headerChecks?: Array<{ header: string; value: string; status: string }>;
      discoveredPaths?: Array<{ path: string; status: number; contentType: string }>;
      findings?: Array<{ title: string; severity: string; owaspCategory: string; cweId: string; remediation?: string }>;
    } | null;

    const failedHeaderNames = (webRes?.headerChecks ?? [])
      .filter((h) => h.status !== 'Pass')
      .map((h) => h.header);

    return (
      <div className="space-y-6">
        <div>
          <h1 className="font-display text-2xl font-bold text-white flex items-center gap-2.5">
            <Globe className="w-6 h-6 text-blue-400" />
            <span>{t.webTitle}</span>
          </h1>
          <p className="text-sm text-slate-400 mt-1">{t.webDesc}</p>
        </div>

        <form onSubmit={runWebScan} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
          {error && (
            <div className="p-3 rounded-md bg-red-950/50 border border-red-800 text-xs text-red-300">{error}</div>
          )}
          <div className="flex flex-col sm:flex-row gap-3">
            <input
              required
              dir="ltr"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={`https://${activeProject.authorizedDomains[0] || 'example.com'}`}
              className="flex-1 px-3.5 py-2 rounded-lg bg-[#0B0F17] border border-slate-800 font-mono text-sm text-white focus:outline-none focus:border-blue-500"
            />
            <button
              type="submit"
              disabled={running || runningFull}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-xs font-medium text-white inline-flex items-center justify-center gap-2 cursor-pointer whitespace-nowrap"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{running ? t.inspecting : t.runWebScan}</span>
            </button>
            <button
              type="button"
              onClick={runFullScan}
              disabled={running || runningFull || !target.trim()}
              className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 disabled:opacity-60 text-xs font-medium text-white inline-flex items-center justify-center gap-2 cursor-pointer whitespace-nowrap"
            >
              <Layers className="w-3.5 h-3.5 text-blue-400" />
              <span>{runningFull ? t.runningFull : t.runFullScan}</span>
            </button>
          </div>
          <div className="flex flex-wrap gap-5 text-xs text-slate-300">
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={checkTls} onChange={(e) => setCheckTls(e.target.checked)} />
              <span>{lang === 'ar' ? 'تدقيق شهادة TLS والتشفير' : 'TLS Certificate & Cipher Audit'}</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={checkHttpRedirect}
                onChange={(e) => setCheckHttpRedirect(e.target.checked)}
              />
              <span>{lang === 'ar' ? 'التحقق من التحويل التلقائي إلى HTTPS' : 'HTTP-to-HTTPS Enforcement Check'}</span>
            </label>
            <label className="inline-flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={checkPassivePaths}
                onChange={(e) => setCheckPassivePaths(e.target.checked)}
              />
              <span>
                {lang === 'ar'
                  ? 'فحص المسارات السلبية وحماية .env / .git'
                  : 'Passive Endpoint & Dotfile Exposure Checks'}
              </span>
            </label>
          </div>
        </form>

        {fullOutput && (
          <div className="grid lg:grid-cols-2 gap-6">
            {fullOutput.discovery && (
              <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
                <div className="text-sm font-semibold text-white">{t.fullDnsSummary}</div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <div className="text-slate-400">IP / A Records</div>
                    <div dir="ltr" className="font-mono text-slate-200 mt-0.5">
                      {fullOutput.discovery.aRecords?.join(', ') || fullOutput.discovery.resolvedIp || '—'}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-400">SPF / DMARC</div>
                    <div className="mt-0.5 text-slate-200">
                      SPF: {fullOutput.discovery.spfConfigured ? 'Pass' : 'Missing'} · DMARC:{' '}
                      {fullOutput.discovery.dmarcConfigured ? 'Pass' : 'Missing'}
                    </div>
                  </div>
                </div>
                <div>
                  <div className="text-slate-400 mb-1">
                    {lang === 'ar' ? 'النطاقات الفرعية المكتشفة' : 'Discovered Subdomains'} (
                    {fullOutput.discovery.subdomains?.length ?? 0})
                  </div>
                  <div dir="ltr" className="font-mono text-[11px] text-slate-300 max-h-24 overflow-y-auto">
                    {fullOutput.discovery.subdomains?.length
                      ? fullOutput.discovery.subdomains.slice(0, 15).join(', ')
                      : 'None'}
                  </div>
                </div>
              </div>
            )}

            <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-3 text-xs">
              <div className="text-sm font-semibold text-white">{t.fullPortsSummary}</div>
              {fullOutput.network ? (
                fullOutput.network.openPorts && fullOutput.network.openPorts.length > 0 ? (
                  <div className="space-y-1.5 font-mono">
                    {fullOutput.network.openPorts.map((p) => (
                      <div key={p.port} className="flex items-center justify-between text-slate-300">
                        <span className="text-emerald-400">
                          {p.port}/tcp ({p.service})
                        </span>
                        <span className="text-slate-400 truncate max-w-[220px]">{p.banner || 'open'}</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-slate-400">
                    {lang === 'ar' ? 'لم يتم رصد منافذ غير آمنة مفتوحة.' : 'No unexpected open TCP ports detected.'}
                  </div>
                )
              ) : (
                <div className="text-slate-400">
                  {lang === 'ar'
                    ? 'فحص المنافذ متجاوز لأن "Network Scanning" غير مفعّل في طرق المشروع.'
                    : 'Port probe skipped because "Network Scanning" is not enabled in project approved methods.'}
                </div>
              )}
            </div>
          </div>
        )}

        {webRes && (
          <div className="space-y-6">
            <div className="grid sm:grid-cols-4 gap-4">
              <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
                <div className="text-xs text-slate-400">HTTP Status</div>
                <div className="mt-1 text-xl font-bold font-mono tabular-nums text-white">{webRes.statusCode}</div>
                <div className="text-xs text-slate-500 font-mono tabular-nums">{webRes.responseTimeMs} ms</div>
              </div>
              <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
                <div className="text-xs text-slate-400">TLS Protocol</div>
                <div className="mt-1 text-xl font-bold font-mono text-white">
                  {webRes.tlsInfo?.protocol ?? 'N/A'}
                </div>
                <div className="text-xs text-slate-500 truncate">{webRes.tlsInfo?.issuer ?? 'No TLS'}</div>
              </div>
              <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
                <div className="text-xs text-slate-400">{lang === 'ar' ? 'أيام صلاحية الشهادة' : 'Cert Days Left'}</div>
                <div className="mt-1 text-xl font-bold font-mono tabular-nums text-white">
                  {webRes.tlsInfo?.daysRemaining ?? '—'}
                </div>
                <div className="text-xs text-slate-500">
                  {webRes.tlsInfo?.authorized ? 'Trusted Chain' : 'Check Chain'}
                </div>
              </div>
              <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
                <div className="text-xs text-slate-400">{lang === 'ar' ? 'الملاحظات المرصودة' : 'Issues Detected'}</div>
                <div className="mt-1 text-xl font-bold font-mono tabular-nums text-white">
                  {webRes.findings?.length ?? 0}
                </div>
                <div className="text-xs text-slate-500">
                  {lang === 'ar' ? 'تم الحفظ في قاعدة الثغرات' : 'Saved to Vulnerability DB'}
                </div>
              </div>
            </div>

            <div className="grid lg:grid-cols-2 gap-6">
              <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold text-white">
                  {t.headerPosture}
                </div>
                <div className="divide-y divide-slate-800/70 text-xs">
                  {(webRes.headerChecks ?? []).map((hc) => (
                    <div key={hc.header} className="px-4 py-2.5 flex items-center justify-between gap-4">
                      <span dir="ltr" className="font-mono text-slate-200">{hc.header}</span>
                      <span
                        className={`inline-flex items-center gap-1.5 font-medium ${
                          hc.status === 'Pass' ? 'text-emerald-400' : 'text-red-400'
                        }`}
                      >
                        {hc.status === 'Pass' ? (
                          <CheckCircle2 className="w-3.5 h-3.5" />
                        ) : (
                          <XCircle className="w-3.5 h-3.5" />
                        )}
                        <span>{hc.status}</span>
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-4">
                <div>
                  <h3 className="text-sm font-semibold text-white mb-2">{t.techDetected}</h3>
                  <p dir="ltr" className="text-xs text-slate-300 font-mono">
                    {webRes.technologies?.length ? webRes.technologies.join(' · ') : 'No server/framework headers exposed'}
                  </p>
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-white mb-2">{t.passiveChecks}</h3>
                  <div className="space-y-1.5 text-xs font-mono">
                    {(webRes.discoveredPaths ?? []).map((p) => (
                      <div key={p.path} dir="ltr" className="flex items-center justify-between text-slate-300">
                        <span>{p.path}</span>
                        <span className={p.status === 200 ? 'text-emerald-400' : 'text-slate-500'}>
                          HTTP {p.status}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>

            {(failedHeaderNames.length > 0 || (webRes.findings?.length ?? 0) > 0) && (
              <RemediationConfigPanel
                failedHeaders={failedHeaderNames}
                detectedStack={webRes.detectedServerStack}
                lang={lang}
              />
            )}
          </div>
        )}
      </div>
    );
  }

  if (mode === 'asset-discovery') {
    const disc = scanOutput as {
      domain?: string;
      resolvedIp?: string;
      aRecords?: string[];
      mxRecords?: Array<{ exchange: string; priority: number }>;
      spfConfigured?: boolean;
      dmarcConfigured?: boolean;
      subdomains?: string[];
    } | null;

    return (
      <div className="space-y-6">
        <div>
          <h1 className="font-display text-2xl font-bold text-white flex items-center gap-2.5">
            <Radar className="w-6 h-6 text-blue-400" />
            <span>Asset Discovery &amp; DNS Reconnaissance</span>
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Discover subdomains via Certificate Transparency logs, evaluate DNS/SPF/DMARC security posture, and maintain project asset inventory.
          </p>
        </div>

        <form onSubmit={runDiscoveryScan} className="bg-[#111827] border border-slate-800 rounded-lg p-5 flex flex-col sm:flex-row gap-3">
          <input
            required
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder={`Authorized root domain (e.g. ${activeProject.authorizedDomains[0] || 'example.com'})`}
            className="flex-1 px-3.5 py-2 rounded-lg bg-[#0B0F17] border border-slate-800 font-mono text-sm text-white focus:outline-none focus:border-blue-500"
          />
          <button
            type="submit"
            disabled={running}
            className="px-5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-xs font-medium text-white cursor-pointer whitespace-nowrap"
          >
            {running ? 'Discovering Assets...' : 'Run DNS & CT Discovery'}
          </button>
        </form>

        {error && (
          <div className="p-3 rounded-md bg-red-950/50 border border-red-800 text-xs text-red-300">{error}</div>
        )}

        {disc && (
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-3 text-xs">
            <div className="font-semibold text-sm text-white">
              Reconnaissance Result for <span className="font-mono">{disc.domain}</span> ({disc.resolvedIp})
            </div>
            <div className="grid sm:grid-cols-3 gap-4">
              <div>
                <div className="text-slate-400">A Records</div>
                <div className="font-mono text-slate-200 mt-1">{disc.aRecords?.join(', ') || 'None'}</div>
              </div>
              <div>
                <div className="text-slate-400">Email Security (SPF / DMARC)</div>
                <div className="text-slate-200 mt-1">
                  SPF: {disc.spfConfigured ? 'Configured' : 'Missing'} · DMARC:{' '}
                  {disc.dmarcConfigured ? 'Configured' : 'Missing'}
                </div>
              </div>
              <div>
                <div className="text-slate-400">CT-Log Subdomains</div>
                <div className="font-mono tabular-nums text-slate-200 mt-1">
                  {disc.subdomains?.length ?? 0} discovered
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Register Manual Asset + Inventory Table */}
        <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <h2 className="font-display text-sm font-semibold text-white">
              Project Asset Inventory ({assets.length})
            </h2>
            <form onSubmit={handleAddManualAsset} className="flex items-center gap-2">
              <select
                value={manualAssetType}
                onChange={(e) => setManualAssetType(e.target.value)}
                className="px-2.5 py-1.5 rounded-md bg-[#0B0F17] border border-slate-800 text-xs text-slate-200"
              >
                <option>Domain</option>
                <option>Subdomain</option>
                <option>IP</option>
                <option>API</option>
                <option>MobileApp</option>
              </select>
              <input
                value={manualAssetId}
                onChange={(e) => setManualAssetId(e.target.value)}
                placeholder="Add asset identifier..."
                className="px-3 py-1.5 rounded-md bg-[#0B0F17] border border-slate-800 font-mono text-xs text-white"
              />
              <button
                type="submit"
                className="px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-white cursor-pointer"
              >
                Register
              </button>
            </form>
          </div>
          {assets.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500">
              No assets inventoried for this project yet.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Type</th>
                    <th className="py-2.5 px-4 font-medium">Identifier</th>
                    <th className="py-2.5 px-4 font-medium">Source</th>
                    <th className="py-2.5 px-4 font-medium">Technologies / Ports</th>
                    <th className="py-2.5 px-4 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-xs">
                  {assets.map((a) => (
                    <tr key={a.id} className="hover:bg-slate-900/50">
                      <td className="py-2.5 px-4 text-slate-300">{a.assetType}</td>
                      <td className="py-2.5 px-4 font-mono text-white">{a.identifier}</td>
                      <td className="py-2.5 px-4 text-slate-400">{a.discoveredBy}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-400">
                        {a.openPorts?.length
                          ? `Ports: ${a.openPorts.map((p) => p.port).join(', ')}`
                          : a.technologies?.slice(0, 3).join(', ') || '—'}
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        <button
                          onClick={() => handleDeleteAsset(a.id)}
                          className="text-slate-500 hover:text-red-400 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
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
  }

  if (mode === 'bug-bounty') {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="font-display text-2xl font-bold text-white flex items-center gap-2.5">
            <Bug className="w-6 h-6 text-blue-400" />
            <span>Bug Bounty Research Workspace</span>
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Organize authorized bounty programs, enforce strict in-scope vs out-of-scope rules, run passive subdomain discovery, and draft structured bounty reports.
          </p>
        </div>

        <div className="grid lg:grid-cols-12 gap-6">
          <form onSubmit={handleCreateProgram} className="lg:col-span-5 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-3">
            <h2 className="font-display text-sm font-semibold text-white">Register Bounty Program</h2>
            <input
              required
              value={progName}
              onChange={(e) => setProgName(e.target.value)}
              placeholder="Program Name"
              className="w-full px-3 py-2 rounded-md bg-[#0B0F17] border border-slate-800 text-xs text-white"
            />
            <div className="grid grid-cols-2 gap-2">
              <select
                value={progPlatform}
                onChange={(e) => setProgPlatform(e.target.value)}
                className="px-3 py-2 rounded-md bg-[#0B0F17] border border-slate-800 text-xs text-white"
              >
                <option>HackerOne</option>
                <option>Bugcrowd</option>
                <option>Intigriti</option>
                <option>Private</option>
              </select>
              <input
                value={bountyRange}
                onChange={(e) => setBountyRange(e.target.value)}
                placeholder="Bounty Range"
                className="px-3 py-2 rounded-md bg-[#0B0F17] border border-slate-800 text-xs text-white"
              />
            </div>
            <input
              value={inScopeStr}
              onChange={(e) => setInScopeStr(e.target.value)}
              placeholder="In-Scope Assets (comma-separated)"
              className="w-full px-3 py-2 rounded-md bg-[#0B0F17] border border-slate-800 font-mono text-xs text-white"
            />
            <input
              value={outScopeStr}
              onChange={(e) => setOutScopeStr(e.target.value)}
              placeholder="Out-of-Scope Assets (never scan)"
              className="w-full px-3 py-2 rounded-md bg-[#0B0F17] border border-slate-800 font-mono text-xs text-white"
            />
            <button
              type="submit"
              className="w-full py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white cursor-pointer"
            >
              Save Bounty Program
            </button>
          </form>

          <div className="lg:col-span-7 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
            <h2 className="font-display text-sm font-semibold text-white">Active Programs &amp; Scope Rules</h2>
            {programs.length === 0 ? (
              <p className="text-xs text-slate-500 py-6 text-center">No bug bounty programs registered yet.</p>
            ) : (
              <div className="space-y-3">
                {programs.map((prog) => (
                  <div key={prog.id} className="p-3.5 rounded-md bg-[#0B0F17] border border-slate-800 text-xs space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white">
                        {prog.programName} · {prog.platform}
                      </span>
                      <span className="font-mono text-emerald-400">{prog.bountyRange}</span>
                    </div>
                    <div className="text-slate-300 font-mono">
                      In-Scope: {prog.inScopeAssets.join(', ') || 'Inherited from Project'}
                    </div>
                    <div className="text-red-400/90 font-mono">
                      Out-of-Scope: {prog.outOfScopeAssets.join(', ') || 'None specified'}
                    </div>
                  </div>
                ))}
              </div>
            )}

            <div className="pt-4 border-t border-slate-800 space-y-2.5">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold text-white">Bug Bounty Markdown Report Template</h3>
                <button
                  onClick={copyBountyTemplate}
                  className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Copy className="w-3 h-3" />
                  <span>{copiedReport ? 'Copied' : 'Copy Markdown'}</span>
                </button>
              </div>
              <div className="grid sm:grid-cols-2 gap-2">
                <input
                  value={reportDraftTitle}
                  onChange={(e) => setReportDraftTitle(e.target.value)}
                  placeholder="Finding Title"
                  className="px-3 py-1.5 rounded bg-[#0B0F17] border border-slate-800 text-xs text-white"
                />
                <input
                  value={reportDraftAsset}
                  onChange={(e) => setReportDraftAsset(e.target.value)}
                  placeholder="Affected Asset / Endpoint"
                  className="px-3 py-1.5 rounded bg-[#0B0F17] border border-slate-800 font-mono text-xs text-white"
                />
              </div>
              <textarea
                rows={2}
                value={reportDraftSteps}
                onChange={(e) => setReportDraftSteps(e.target.value)}
                placeholder="Authorized verification steps..."
                className="w-full px-3 py-1.5 rounded bg-[#0B0F17] border border-slate-800 text-xs text-white"
              />
            </div>
          </div>
        </div>
      </div>
    );
  }

  if (mode === 'api-security') {
    const apiAudit = scanOutput as {
      title?: string;
      specType?: string;
      endpoints?: Array<{ method: string; path: string; authenticated: boolean; riskTags: string[] }>;
      findings?: Array<{ title: string; severity: string; owaspCategory: string }>;
    } | null;

    return (
      <div className="space-y-6">
        <div>
          <h1 className="font-display text-2xl font-bold text-white flex items-center gap-2.5">
            <Webhook className="w-6 h-6 text-blue-400" />
            <span>API Security Assessment</span>
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Import OpenAPI 3.x, Swagger 2.0, or GraphQL specifications to inventory endpoints and audit for BOLA, Broken Auth, BFLA, and Excessive Data Exposure.
          </p>
        </div>

        <form onSubmit={handleAuditApiSpec} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
          {error && (
            <div className="p-3 rounded-md bg-red-950/50 border border-red-800 text-xs text-red-300">{error}</div>
          )}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <input
              value={specName}
              onChange={(e) => setSpecName(e.target.value)}
              placeholder="API Name (e.g. Core Payments API)"
              className="flex-1 min-w-[240px] px-3.5 py-2 rounded-lg bg-[#0B0F17] border border-slate-800 text-sm text-white"
            />
            <button
              type="button"
              onClick={() => {
                setSpecName('Partner Banking API');
                setRawSpec(SAMPLE_OPENAPI);
              }}
              className="px-3 py-2 rounded-lg border border-slate-700 hover:bg-slate-800 text-xs text-slate-300 cursor-pointer"
            >
              Load Sample OpenAPI Spec
            </button>
            <button
              type="submit"
              disabled={running}
              className="px-5 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-xs font-medium text-white cursor-pointer"
            >
              {running ? 'Auditing Spec...' : 'Audit API Specification'}
            </button>
          </div>
          <textarea
            required
            rows={7}
            value={rawSpec}
            onChange={(e) => setRawSpec(e.target.value)}
            placeholder="Paste OpenAPI JSON/YAML, Swagger 2.0, or GraphQL SDL schema..."
            className="w-full px-3.5 py-2.5 rounded-lg bg-[#0B0F17] border border-slate-800 font-mono text-xs text-slate-200 focus:outline-none focus:border-blue-500"
          />
        </form>

        {(apiAudit || selectedSpec) && (
          <div className="grid lg:grid-cols-12 gap-6">
            <div className="lg:col-span-4 bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-2">
              <h2 className="font-display text-sm font-semibold text-white mb-2">Audited API Specifications</h2>
              {specs.map((sp) => (
                <button
                  key={sp.id}
                  onClick={() => setSelectedSpec(sp)}
                  className={`w-full text-left p-3 rounded-md border text-xs cursor-pointer ${
                    selectedSpec?.id === sp.id
                      ? 'bg-blue-600/15 border-blue-500/60 text-white'
                      : 'bg-[#0B0F17] border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  <div className="font-semibold">{sp.name}</div>
                  <div className="text-slate-400 font-mono mt-0.5 tabular-nums">
                    {sp.specType} · {sp.endpointsCount} endpoints
                  </div>
                </button>
              ))}
            </div>

            <div className="lg:col-span-8 bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold text-white">
                Endpoint Inventory &amp; Authorization Audit ({selectedSpec?.name ?? apiAudit?.title})
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                      <th className="py-2.5 px-4 font-medium">Method</th>
                      <th className="py-2.5 px-4 font-medium">Path / Operation</th>
                      <th className="py-2.5 px-4 font-medium">Auth</th>
                      <th className="py-2.5 px-4 font-medium">Risk Indicators</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 text-xs">
                    {(selectedSpec?.parsedEndpoints ?? apiAudit?.endpoints ?? []).map((ep, idx) => (
                      <tr key={idx} className="hover:bg-slate-900/50">
                        <td className="py-2.5 px-4 font-mono font-semibold text-blue-400">{ep.method}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-200">{ep.path}</td>
                        <td className="py-2.5 px-4">
                          <span className={ep.authenticated ? 'text-emerald-400' : 'text-amber-400'}>
                            {ep.authenticated ? 'Protected' : 'Unauthenticated'}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 text-slate-400">
                          {ep.riskTags?.length ? ep.riskTags.join(' · ') : 'Nominal'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {apiAudit?.findings && apiAudit.findings.length > 0 && (
                <div className="p-4 border-t border-slate-800 space-y-2">
                  <div className="text-xs font-semibold text-white">OWASP API Findings Generated</div>
                  {apiAudit.findings.map((f, i) => (
                    <div key={i} className="flex items-center justify-between text-xs py-1">
                      <span className="text-slate-200">{f.title}</span>
                      <SeverityIndicator severity={f.severity} />
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    );
  }

  // Network Security Mode
  const netRes = scanOutput as {
    target?: string;
    resolvedIp?: string;
    portsScanned?: number[];
    openPorts?: Array<{ port: number; service: string; state: string; banner: string }>;
  } | null;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-white flex items-center gap-2.5">
          <Network className="w-6 h-6 text-blue-400" />
          <span>Network Security &amp; Port Exposure Assessment</span>
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          Rate-limited TCP port and service banner assessment strictly restricted to explicitly authorized domains and IP ranges.
        </p>
      </div>

      <form onSubmit={runNetworkScan} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
        {error && (
          <div className="p-3 rounded-md bg-red-950/50 border border-red-800 text-xs text-red-300">{error}</div>
        )}
        <div className="grid md:grid-cols-4 gap-3">
          <input
            required
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="Authorized host or IP"
            className="md:col-span-2 px-3.5 py-2 rounded-lg bg-[#0B0F17] border border-slate-800 font-mono text-sm text-white"
          />
          <select
            value={portProfile}
            onChange={(e) => setPortProfile(e.target.value as 'web' | 'common' | 'custom')}
            className="px-3 py-2 rounded-lg bg-[#0B0F17] border border-slate-800 text-xs text-white"
          >
            <option value="common">Common Services (16 ports)</option>
            <option value="web">Web Ports (80, 443, 8000, 8080, 8443)</option>
            <option value="custom">Custom Port List</option>
          </select>
          <button
            type="submit"
            disabled={running}
            className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-xs font-medium text-white cursor-pointer"
          >
            {running ? 'Probing Ports...' : 'Run Network Probe'}
          </button>
        </div>

        <div className="grid sm:grid-cols-3 gap-4 text-xs">
          {portProfile === 'custom' && (
            <input
              value={customPorts}
              onChange={(e) => setCustomPorts(e.target.value)}
              placeholder="22, 80, 443, 5432"
              className="px-3 py-1.5 rounded bg-[#0B0F17] border border-slate-800 font-mono text-white"
            />
          )}
          <label className="flex items-center gap-2 text-slate-300">
            <span>Concurrency: {concurrency}</span>
            <input
              type="range"
              min={1}
              max={8}
              value={concurrency}
              onChange={(e) => setConcurrency(Number(e.target.value))}
            />
          </label>
          <label className="flex items-center gap-2 text-slate-300">
            <span>Rate Delay: {rateDelayMs}ms</span>
            <input
              type="range"
              min={0}
              max={300}
              step={20}
              value={rateDelayMs}
              onChange={(e) => setRateDelayMs(Number(e.target.value))}
            />
          </label>
        </div>
      </form>

      {/* Network Topology Visualization (SVG) */}
      <div className="grid lg:grid-cols-12 gap-6">
        <div className="lg:col-span-6 bg-[#111827] border border-slate-800 rounded-lg p-5">
          <h2 className="font-display text-sm font-semibold text-white mb-3">Authorized Host Topology</h2>
          <svg viewBox="0 0 460 220" className="w-full h-52 bg-[#0B0F17] rounded-md border border-slate-800/80">
            <rect x="20" y="85" width="110" height="44" rx="6" fill="#1E293B" stroke="#3B82F6" strokeWidth="1" />
            <text x="75" y="111" textAnchor="middle" fill="#F8FAFC" fontSize="11" fontFamily="Plus Jakarta Sans">
              Scope Gateway
            </text>
            {(netRes?.openPorts?.length ? netRes.openPorts : assets.slice(0, 4).flatMap((a) => a.openPorts?.slice(0, 2) ?? [])).slice(0, 5).map((op, idx, arr) => {
              const y = 28 + idx * (170 / Math.max(arr.length, 1));
              return (
                <g key={`${op.port}-${idx}`}>
                  <line x1="130" y1="107" x2="275" y2={y + 14} stroke="#334155" strokeWidth="1.5" />
                  <rect x="275" y={y} width="160" height="28" rx="4" fill="#111827" stroke="#475569" strokeWidth="1" />
                  <text x="285" y={y + 18} fill="#E2E8F0" fontSize="11" fontFamily="JetBrains Mono">
                    :{op.port} · {op.service}
                  </text>
                </g>
              );
            })}
            {!netRes && assets.every((a) => !a.openPorts?.length) && (
              <text x="290" y="112" textAnchor="middle" fill="#64748B" fontSize="11">
                Run network probe to map open services
              </text>
            )}
          </svg>
        </div>

        <div className="lg:col-span-6 bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 text-sm font-semibold text-white">
            Open Ports &amp; Service Banners
          </div>
          {!netRes ? (
            <div className="p-8 text-center text-xs text-slate-500">
              Launch an authorized network probe above to inspect open ports and service banners.
            </div>
          ) : netRes.openPorts?.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-400">
              No open TCP ports detected among the {netRes.portsScanned?.length} probed ports on {netRes.target}.
            </div>
          ) : (
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                  <th className="py-2 px-4 font-medium">Port</th>
                  <th className="py-2 px-4 font-medium">Service</th>
                  <th className="py-2 px-4 font-medium">Banner</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs">
                {netRes.openPorts?.map((p) => (
                  <tr key={p.port}>
                    <td className="py-2 px-4 font-mono tabular-nums text-emerald-400">{p.port}/tcp</td>
                    <td className="py-2 px-4 text-slate-200">{p.service}</td>
                    <td className="py-2 px-4 font-mono text-slate-400 truncate max-w-[200px]">
                      {p.banner || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
