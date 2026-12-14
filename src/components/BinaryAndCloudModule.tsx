import React, { useEffect, useState } from 'react';
import { Cpu, Biohazard, Smartphone, Cloud, Upload, ShieldAlert } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import type { ArtifactAnalysis, NavModule, Project } from '../types.ts';
import { SeverityIndicator } from './SeverityText.tsx';

interface Props {
  mode: Extract<
    NavModule,
    'reverse-engineering' | 'malware-analysis' | 'mobile-security' | 'cloud-security'
  >;
  activeProject: Project | null;
  onRefreshDashboard: () => void;
  onNavigate: (mod: NavModule) => void;
}

const SAMPLE_AWS_IAM = `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": "*",
      "Action": ["s3:GetObject", "s3:*"],
      "Resource": "*"
    }
  ],
  "IpPermissions": [
    {
      "FromPort": 22,
      "ToPort": 22,
      "IpProtocol": "tcp",
      "IpRanges": [{ "CidrIp": "0.0.0.0/0" }]
    }
  ],
  "encryption": false,
  "cloudTrailEnabled": false
}`;

export function BinaryAndCloudModule({ mode, activeProject, onRefreshDashboard, onNavigate }: Props) {
  const [artifacts, setArtifacts] = useState<ArtifactAnalysis[]>([]);
  const [selectedArtifact, setSelectedArtifact] = useState<ArtifactAnalysis | null>(null);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState('');

  // Cloud Security state
  const [cloudProvider, setCloudProvider] = useState<'AWS' | 'Azure' | 'GCP'>('AWS');
  const [cloudResourceName, setCloudResourceName] = useState('prod-s3-iam-policy');
  const [cloudJson, setCloudJson] = useState('');
  const [cloudResult, setCloudResult] = useState<{
    checksEvaluated: number;
    findings: Array<{ title: string; severity: string; cweId: string; remediation: string }>;
  } | null>(null);

  const moduleName =
    mode === 'reverse-engineering'
      ? 'Reverse Engineering'
      : mode === 'malware-analysis'
        ? 'Malware Analysis'
        : 'Mobile Security';

  const loadArtifacts = async () => {
    if (!activeProject || mode === 'cloud-security') return;
    try {
      const r = await authFetch(
        `/api/artifacts?projectId=${activeProject.id}&module=${encodeURIComponent(moduleName)}`,
      );
      const d = await r.json();
      if (r.ok) {
        setArtifacts(d.artifacts ?? []);
        if ((d.artifacts ?? []).length > 0) setSelectedArtifact(d.artifacts[0]);
        else setSelectedArtifact(null);
      }
    } catch {
      // handled per upload
    }
  };

  useEffect(() => {
    setError('');
    setCloudResult(null);
    loadArtifacts();
  }, [mode, activeProject?.id]);

  if (!activeProject) {
    return (
      <div className="bg-[#111827] border border-slate-800 rounded-lg p-10 text-center">
        <h2 className="font-display text-lg font-semibold text-white">Active Project Required</h2>
        <p className="text-xs text-slate-400 mt-1 mb-4">
          Select or create an authorized project before analyzing binaries, mobile builds, or cloud configs.
        </p>
        <button
          onClick={() => onNavigate('projects')}
          className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white cursor-pointer"
        >
          Go to Projects &amp; Scope
        </button>
      </div>
    );
  }

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError('');
    if (file.size > 15 * 1024 * 1024) {
      setError('File exceeds 15 MB static analysis buffer limit.');
      return;
    }

    setUploading(true);
    try {
      const arrayBuf = await file.arrayBuffer();
      const bytes = new Uint8Array(arrayBuf);
      let binary = '';
      const chunkSize = 0x8000;
      for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
      }
      const base64Data = btoa(binary);

      const resp = await authFetch('/api/artifacts/analyze', {
        method: 'POST',
        body: JSON.stringify({
          projectId: activeProject.id,
          module: moduleName,
          fileName: file.name,
          base64Data,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Static analysis failed');
      await loadArtifacts();
      setSelectedArtifact(data.artifact);
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Static analysis failed');
    } finally {
      setUploading(false);
      e.target.value = '';
    }
  };

  const handleCloudAudit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setUploading(true);
    try {
      const resp = await authFetch('/api/cloud/audit', {
        method: 'POST',
        body: JSON.stringify({
          projectId: activeProject.id,
          provider: cloudProvider,
          resourceName: cloudResourceName,
          configJson: cloudJson,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Cloud audit failed');
      setCloudResult(data.audit);
      onRefreshDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cloud posture audit failed');
    } finally {
      setUploading(false);
    }
  };

  if (mode === 'cloud-security') {
    return (
      <div className="space-y-6">
        <div>
          <h1 className="font-display text-2xl font-bold text-white flex items-center gap-2.5">
            <Cloud className="w-6 h-6 text-blue-400" />
            <span>Cloud Security Posture Assessment</span>
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Read-only IAM policy, storage bucket ACL, Security Group / NSG ingress, encryption, and audit logging evaluation for AWS, Azure, and GCP.
          </p>
        </div>

        <form onSubmit={handleCloudAudit} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
          {error && (
            <div className="p-3 rounded-md bg-red-950/50 border border-red-800 text-xs text-red-300">{error}</div>
          )}
          <div className="grid md:grid-cols-4 gap-3">
            <select
              value={cloudProvider}
              onChange={(e) => setCloudProvider(e.target.value as 'AWS' | 'Azure' | 'GCP')}
              className="px-3 py-2 rounded-lg bg-[#0B0F17] border border-slate-800 text-xs text-white"
            >
              <option value="AWS">AWS (IAM / S3 / EC2 SG)</option>
              <option value="Azure">Microsoft Azure (RBAC / NSG)</option>
              <option value="GCP">Google Cloud Platform (IAM)</option>
            </select>
            <input
              required
              value={cloudResourceName}
              onChange={(e) => setCloudResourceName(e.target.value)}
              placeholder="Resource or Policy Name"
              className="md:col-span-2 px-3 py-2 rounded-lg bg-[#0B0F17] border border-slate-800 font-mono text-xs text-white"
            />
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => setCloudJson(SAMPLE_AWS_IAM)}
                className="px-3 py-2 rounded-lg border border-slate-700 hover:bg-slate-800 text-xs text-slate-300 cursor-pointer whitespace-nowrap"
              >
                Load Sample
              </button>
              <button
                type="submit"
                disabled={uploading}
                className="flex-1 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-xs font-medium text-white cursor-pointer whitespace-nowrap"
              >
                {uploading ? 'Auditing...' : 'Run Audit'}
              </button>
            </div>
          </div>

          <textarea
            required
            rows={8}
            value={cloudJson}
            onChange={(e) => setCloudJson(e.target.value)}
            placeholder="Paste read-only AWS IAM Policy, S3 Policy, Security Group, Azure NSG, or GCP IAM binding JSON..."
            className="w-full px-3.5 py-2.5 rounded-lg bg-[#0B0F17] border border-slate-800 font-mono text-xs text-slate-200 focus:outline-none focus:border-blue-500"
          />
        </form>

        {cloudResult && (
          <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="font-display text-sm font-semibold text-white">
                Cloud Audit Results ({cloudResult.checksEvaluated} policy blocks evaluated)
              </h2>
              <span className="text-xs font-mono text-slate-400">
                {cloudResult.findings.length} misconfigurations saved
              </span>
            </div>
            {cloudResult.findings.length === 0 ? (
              <p className="text-xs text-emerald-400">No critical IAM, public exposure, or ingress issues detected.</p>
            ) : (
              <div className="divide-y divide-slate-800">
                {cloudResult.findings.map((f, i) => (
                  <div key={i} className="py-3 space-y-1">
                    <div className="flex items-center justify-between gap-4">
                      <span className="text-sm font-medium text-white">{f.title}</span>
                      <SeverityIndicator severity={f.severity} />
                    </div>
                    <p className="text-xs text-slate-400">{f.remediation}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    );
  }

  // Binary, APK, Mobile, Malware Static Lab
  const Icon =
    mode === 'reverse-engineering' ? Cpu : mode === 'malware-analysis' ? Biohazard : Smartphone;
  const meta = (selectedArtifact?.extractedMetadata ?? {}) as Record<string, unknown>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-white flex items-center gap-2.5">
          <Icon className="w-6 h-6 text-blue-400" />
          <span>{moduleName} — Isolated Static Lab</span>
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          {mode === 'malware-analysis'
            ? 'Files are hashed (SHA-256/SHA-1/MD5), entropy-scored, and parsed strictly in isolated memory. Uploaded samples are never executed.'
            : mode === 'mobile-security'
              ? 'Upload Android APK or mobile config files for binary AndroidManifest.xml parsing, permission review, hardcoded secret scanning, and OWASP MASVS mapping.'
              : 'Inspect ELF, PE, DEX, and APK artifacts statically for architecture headers, exported components, suspicious APIs, and embedded secrets.'}
        </p>
      </div>

      <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="text-xs text-slate-300 space-y-1">
          <div className="font-semibold text-white">Upload Artifact for Static Inspection (Max 15 MB)</div>
          <div className="text-slate-400">
            Supported: .apk, .dex, .elf, .so, .exe, .dll, .zip, .xml, .json, .js, .py
          </div>
        </div>
        <label className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white inline-flex items-center gap-2 cursor-pointer">
          <Upload className="w-4 h-4" />
          <span>{uploading ? 'Analyzing Safely...' : 'Select File to Analyze'}</span>
          <input type="file" onChange={handleFileUpload} disabled={uploading} className="hidden" />
        </label>
      </div>

      {error && (
        <div className="p-3 rounded-md bg-red-950/50 border border-red-800 text-xs text-red-300">{error}</div>
      )}

      {artifacts.length === 0 ? (
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-10 text-center text-xs text-slate-500">
          No artifacts analyzed under {moduleName} for this project yet.
        </div>
      ) : (
        <div className="grid lg:grid-cols-12 gap-6">
          <div className="lg:col-span-4 bg-[#111827] border border-slate-800 rounded-lg p-4 space-y-2">
            <h2 className="font-display text-sm font-semibold text-white mb-2">Analyzed Artifacts</h2>
            {artifacts.map((art) => (
              <button
                key={art.id}
                onClick={() => setSelectedArtifact(art)}
                className={`w-full text-left p-3 rounded-md border text-xs cursor-pointer ${
                  selectedArtifact?.id === art.id
                    ? 'bg-blue-600/15 border-blue-500/60 text-white'
                    : 'bg-[#0B0F17] border-slate-800 text-slate-300'
                }`}
              >
                <div className="font-semibold truncate">{art.fileName}</div>
                <div className="text-slate-400 font-mono mt-0.5 tabular-nums">
                  {art.fileFormat} · {(art.fileSize / 1024).toFixed(1)} KB
                </div>
              </button>
            ))}
          </div>

          {selectedArtifact && (
            <div className="lg:col-span-8 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-5 text-xs">
              <div>
                <h3 className="font-display text-base font-semibold text-white">{selectedArtifact.fileName}</h3>
                <p className="text-slate-400 mt-1">{selectedArtifact.findingsSummary}</p>
              </div>

              <div className="grid sm:grid-cols-2 gap-3 p-3.5 rounded-md bg-[#0B0F17] border border-slate-800 font-mono">
                <div className="break-all">
                  <span className="text-slate-500">SHA-256: </span>
                  <span className="text-slate-200">{selectedArtifact.sha256}</span>
                </div>
                <div className="break-all">
                  <span className="text-slate-500">SHA-1: </span>
                  <span className="text-slate-200">{selectedArtifact.sha1}</span>
                </div>
                <div>
                  <span className="text-slate-500">MD5: </span>
                  <span className="text-slate-200">{selectedArtifact.md5}</span>
                </div>
                <div>
                  <span className="text-slate-500">Entropy: </span>
                  <span className="text-slate-200 tabular-nums">{String(meta.entropy ?? '—')} bits/byte</span>
                </div>
              </div>

              {Boolean(meta.packageName || Array.isArray(meta.permissions)) && (
                <div className="space-y-2">
                  <div className="font-semibold text-white">Android Manifest &amp; MASVS Posture</div>
                  <div className="grid sm:grid-cols-4 gap-2 p-3 rounded-md bg-[#0B0F17] border border-slate-800">
                    <div>
                      <span className="text-slate-500">Package: </span>
                      <span className="font-mono text-slate-200">{String(meta.packageName ?? 'Unknown')}</span>
                    </div>
                    <div>
                      <span className="text-slate-500">Debuggable: </span>
                      <span className={meta.debuggable ? 'text-red-400 font-semibold' : 'text-emerald-400'}>
                        {meta.debuggable ? 'TRUE' : 'false'}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-500">allowBackup: </span>
                      <span className={meta.allowBackup ? 'text-amber-400 font-semibold' : 'text-emerald-400'}>
                        {meta.allowBackup ? 'TRUE' : 'false'}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-500">Exported Components: </span>
                      <span className="font-mono tabular-nums text-slate-200">
                        {String(meta.exportedComponentsCount ?? 0)}
                      </span>
                    </div>
                  </div>
                  {Array.isArray(meta.permissions) && meta.permissions.length > 0 && (
                    <div className="text-slate-300 font-mono leading-relaxed">
                      Permissions ({meta.permissions.length}): {(meta.permissions as string[]).slice(0, 12).join(', ')}
                    </div>
                  )}
                </div>
              )}

              <div className="grid sm:grid-cols-2 gap-4">
                <div>
                  <div className="font-semibold text-white mb-1.5">Extracted IOCs &amp; Network Indicators</div>
                  <div className="p-3 rounded-md bg-[#0B0F17] border border-slate-800 font-mono text-[11px] text-slate-300 max-h-40 overflow-y-auto space-y-1">
                    <div>URLs ({selectedArtifact.iocs?.urls?.length ?? 0}): {selectedArtifact.iocs?.urls?.slice(0, 5).join(', ') || 'None'}</div>
                    <div>IPs ({selectedArtifact.iocs?.ips?.length ?? 0}): {selectedArtifact.iocs?.ips?.slice(0, 5).join(', ') || 'None'}</div>
                    <div>Suspicious APIs: {selectedArtifact.iocs?.suspiciousApis?.join(', ') || 'None'}</div>
                  </div>
                </div>
                <div>
                  <div className="font-semibold text-white mb-1.5 flex items-center gap-1.5">
                    <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                    <span>Hardcoded Secret Patterns</span>
                  </div>
                  <div className="p-3 rounded-md bg-[#0B0F17] border border-slate-800 font-mono text-[11px] text-slate-300 max-h-40 overflow-y-auto">
                    {(selectedArtifact.iocs?.secretMatches ?? []).length === 0 ? (
                      <span className="text-emerald-400">No hardcoded secret patterns matched.</span>
                    ) : (
                      selectedArtifact.iocs?.secretMatches?.map((sm, idx) => (
                        <div key={idx} className="text-red-300">
                          {sm.type}: {sm.preview}
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
