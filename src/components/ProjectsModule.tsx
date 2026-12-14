import React, { useState } from 'react';
import { Plus, Trash2, ShieldCheck, Calendar, Globe } from 'lucide-react';
import { authFetch } from '../lib/firebase.ts';
import { UI_TEXT } from '../lib/i18n.ts';
import type { AppLanguage, Project } from '../types.ts';
import { StatusIndicator } from './SeverityText.tsx';

interface Props {
  projects: Project[];
  activeProjectId: number | null;
  lang?: AppLanguage;
  onSelectProject: (id: number) => void;
  onRefresh: () => void;
}

const ALL_METHODS = [
  'Full Authorized Assessment',
  'Passive Reconnaissance',
  'Web Assessment',
  'API Assessment',
  'Network Scanning',
  'Mobile & Binary Analysis',
  'Cloud Posture Audit',
];

export function ProjectsModule({
  projects,
  activeProjectId,
  lang = 'en',
  onSelectProject,
  onRefresh,
}: Props) {
  const t = UI_TEXT[lang];
  const [showForm, setShowForm] = useState(projects.length === 0);
  const [name, setName] = useState('');
  const [organization, setOrganization] = useState('');
  const [description, setDescription] = useState('');
  const [domainsInput, setDomainsInput] = useState('');
  const [ipsInput, setIpsInput] = useState('');
  const [authEvidence, setAuthEvidence] = useState('');
  const [expiresAt, setExpiresAt] = useState(
    new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10),
  );
  const [methods, setMethods] = useState<string[]>([
    'Passive Reconnaissance',
    'Web Assessment',
    'API Assessment',
  ]);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const toggleMethod = (m: string) => {
    setMethods((prev) => (prev.includes(m) ? prev.filter((x) => x !== m) : [...prev, m]));
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const authorizedDomains = domainsInput
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean);
      const authorizedIpRanges = ipsInput
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean);

      const resp = await authFetch('/api/projects', {
        method: 'POST',
        body: JSON.stringify({
          name,
          organization,
          description,
          authorizedDomains,
          authorizedIpRanges,
          approvedMethods: methods,
          authorizationEvidence: authEvidence,
          scopeExpiresAt: expiresAt,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Failed to create project');
      setName('');
      setOrganization('');
      setDescription('');
      setDomainsInput('');
      setIpsInput('');
      setAuthEvidence('');
      setShowForm(false);
      onSelectProject(data.project.id);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Project creation failed');
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggleStatus = async (project: Project) => {
    const nextStatus = project.status === 'Active' ? 'Archived' : 'Active';
    await authFetch(`/api/projects/${project.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: nextStatus }),
    });
    onRefresh();
  };

  const handleDelete = async (id: number) => {
    const resp = await authFetch(`/api/projects/${id}`, { method: 'DELETE' });
    if (resp.ok) onRefresh();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-white">{t.projectsTitle}</h1>
          <p className="text-sm text-slate-400 mt-1">{t.projectsDesc}</p>
        </div>
        <button
          onClick={() => setShowForm((v) => !v)}
          className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white inline-flex items-center gap-2 cursor-pointer whitespace-nowrap"
        >
          <Plus className="w-4 h-4" />
          <span>{showForm ? t.closeForm : t.newProject}</span>
        </button>
      </div>

      {showForm && (
        <form onSubmit={handleCreate} className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-5">
          <h2 className="font-display text-base font-semibold text-white">Register Authorized Assessment Scope</h2>
          {error && (
            <div className="p-3 rounded-md bg-red-950/50 border border-red-800 text-xs text-red-300">{error}</div>
          )}
          <div className="grid md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Project Name *</label>
              <input
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Acme Corp Q4 Web & API Assessment"
                className="w-full px-3 py-2 rounded-md bg-[#0B0F17] border border-slate-800 text-sm text-white focus:outline-none focus:border-blue-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Client / Organization *</label>
              <input
                required
                value={organization}
                onChange={(e) => setOrganization(e.target.value)}
                placeholder="e.g. Acme Financial Technologies"
                className="w-full px-3 py-2 rounded-md bg-[#0B0F17] border border-slate-800 text-sm text-white focus:outline-none focus:border-blue-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Authorized Domains (comma or newline separated)
              </label>
              <textarea
                rows={3}
                value={domainsInput}
                onChange={(e) => setDomainsInput(e.target.value)}
                placeholder="example.com, *.staging.example.com"
                className="w-full px-3 py-2 rounded-md bg-[#0B0F17] border border-slate-800 font-mono text-xs text-white focus:outline-none focus:border-blue-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Authorized IP / CIDR Ranges
              </label>
              <textarea
                rows={3}
                value={ipsInput}
                onChange={(e) => setIpsInput(e.target.value)}
                placeholder="203.0.113.10, 198.51.100.0/24"
                className="w-full px-3 py-2 rounded-md bg-[#0B0F17] border border-slate-800 font-mono text-xs text-white focus:outline-none focus:border-blue-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Authorization Evidence / RoE Reference *
              </label>
              <input
                required
                value={authEvidence}
                onChange={(e) => setAuthEvidence(e.target.value)}
                placeholder="e.g. Signed Rules of Engagement #ROE-2026-041 (CISO Approved)"
                className="w-full px-3 py-2 rounded-md bg-[#0B0F17] border border-slate-800 text-sm text-white focus:outline-none focus:border-blue-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Scope Expiration Date *</label>
              <input
                type="date"
                required
                value={expiresAt}
                onChange={(e) => setExpiresAt(e.target.value)}
                className="w-full px-3 py-2 rounded-md bg-[#0B0F17] border border-slate-800 text-sm text-white font-mono focus:outline-none focus:border-blue-500"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-2">Approved Testing Methods</label>
            <div className="flex flex-wrap gap-2">
              {ALL_METHODS.map((m) => {
                const active = methods.includes(m);
                return (
                  <button
                    type="button"
                    key={m}
                    onClick={() => toggleMethod(m)}
                    className={`px-3 py-1.5 rounded-md text-xs font-medium border cursor-pointer transition-colors ${
                      active
                        ? 'bg-blue-600/20 border-blue-500 text-blue-300'
                        : 'bg-[#0B0F17] border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {m}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Engagement Description</label>
            <input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Scope notes, test windows, and excluded paths"
              className="w-full px-3 py-2 rounded-md bg-[#0B0F17] border border-slate-800 text-sm text-white focus:outline-none focus:border-blue-500"
            />
          </div>

          <div className="flex justify-end gap-3">
            <button
              type="button"
              onClick={() => setShowForm(false)}
              className="px-4 py-2 rounded-lg border border-slate-700 text-xs font-medium text-slate-300 hover:bg-slate-800 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-xs font-medium text-white cursor-pointer"
            >
              {submitting ? 'Saving Scope...' : 'Save Authorized Project'}
            </button>
          </div>
        </form>
      )}

      {projects.length === 0 ? (
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-12 text-center">
          <ShieldCheck className="w-8 h-8 text-blue-400 mx-auto mb-3" />
          <h3 className="font-display text-base font-semibold text-white">No Authorized Projects Configured</h3>
          <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto">
            CyberMind AI enforces mandatory authorization validation. Create a project with authorized domains or IP ranges to unlock assessments.
          </p>
        </div>
      ) : (
        <div className="grid gap-4">
          {projects.map((p) => {
            const isSelected = p.id === activeProjectId;
            return (
              <div
                key={p.id}
                className={`bg-[#111827] border rounded-lg p-5 transition-colors ${
                  isSelected ? 'border-blue-500/70' : 'border-slate-800'
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-3">
                      <h3 className="font-display text-base font-semibold text-white">{p.name}</h3>
                      <StatusIndicator status={p.status} />
                    </div>
                    <div className="text-xs text-slate-400 mt-1 flex flex-wrap items-center gap-2">
                      <span>{p.organization}</span>
                      <span aria-hidden="true">·</span>
                      <span className="inline-flex items-center gap-1 font-mono tabular-nums">
                        <Calendar className="w-3.5 h-3.5" />
                        Expires {new Date(p.scopeExpiresAt).toLocaleDateString()}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="text-slate-300">Auth: {p.authorizationEvidence}</span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => onSelectProject(p.id)}
                      className={`px-3 py-1.5 rounded-md text-xs font-medium cursor-pointer whitespace-nowrap ${
                        isSelected
                          ? 'bg-blue-600 text-white'
                          : 'bg-slate-800 hover:bg-slate-700 text-slate-200'
                      }`}
                    >
                      {isSelected ? 'Active Scope' : 'Set Active'}
                    </button>
                    <button
                      onClick={() => handleToggleStatus(p)}
                      className="px-3 py-1.5 rounded-md border border-slate-700 hover:bg-slate-800 text-xs text-slate-300 cursor-pointer whitespace-nowrap"
                    >
                      {p.status === 'Active' ? 'Archive' : 'Activate'}
                    </button>
                    <button
                      onClick={() => handleDelete(p.id)}
                      title="Delete project"
                      className="p-1.5 rounded-md text-slate-400 hover:text-red-400 hover:bg-slate-800 cursor-pointer"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>

                <div className="mt-4 pt-4 border-t border-slate-800/80 grid md:grid-cols-3 gap-4 text-xs">
                  <div>
                    <div className="text-slate-400 mb-1 flex items-center gap-1.5">
                      <Globe className="w-3.5 h-3.5" />
                      <span>Authorized Domains</span>
                    </div>
                    <div className="font-mono text-slate-200 break-all">
                      {p.authorizedDomains.length ? p.authorizedDomains.join(', ') : 'None'}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-400 mb-1">Authorized IP / CIDR Ranges</div>
                    <div className="font-mono text-slate-200 break-all">
                      {p.authorizedIpRanges.length ? p.authorizedIpRanges.join(', ') : 'None'}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-400 mb-1">Approved Testing Methods</div>
                    <div className="text-slate-300">{p.approvedMethods.join(' · ')}</div>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
