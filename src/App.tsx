import React, { useCallback, useEffect, useState } from 'react';
import { onAuthStateChanged, type User as FirebaseUser } from 'firebase/auth';
import {
  LayoutDashboard,
  FolderKanban,
  Radar,
  Globe,
  Bug,
  Webhook,
  Network,
  Cpu,
  Biohazard,
  Smartphone,
  Cloud,
  Brain,
  ShieldAlert,
  FileText,
  Plug,
  Settings,
  Shield,
  LogOut,
  Menu,
  X,
} from 'lucide-react';
import { auth, authFetch, logOut } from './lib/firebase.ts';
import { GROUP_LABELS, NAV_LABELS, UI_TEXT } from './lib/i18n.ts';
import type { AppLanguage, DashboardPayload, NavModule, Project, UserProfile } from './types.ts';
import { AuthScreen } from './components/AuthScreen.tsx';
import { DashboardModule } from './components/DashboardModule.tsx';
import { ProjectsModule } from './components/ProjectsModule.tsx';
import { SecurityScannersModule } from './components/SecurityScannersModule.tsx';
import { BinaryAndCloudModule } from './components/BinaryAndCloudModule.tsx';
import { VulnerabilityAndAiModule } from './components/VulnerabilityAndAiModule.tsx';
import { ReportsAndAdminModule } from './components/ReportsAndAdminModule.tsx';

interface NavItem {
  id: NavModule;
  label: string;
  group: string;
  Icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'dashboard', label: 'Dashboard', group: 'Command', Icon: LayoutDashboard },
  { id: 'projects', label: 'Projects', group: 'Command', Icon: FolderKanban },
  { id: 'asset-discovery', label: 'Asset Discovery', group: 'Command', Icon: Radar },

  { id: 'web-security', label: 'Web Security', group: 'Assessments', Icon: Globe },
  { id: 'bug-bounty', label: 'Bug Bounty', group: 'Assessments', Icon: Bug },
  { id: 'api-security', label: 'API Security', group: 'Assessments', Icon: Webhook },
  { id: 'network-security', label: 'Network Security', group: 'Assessments', Icon: Network },

  { id: 'reverse-engineering', label: 'Reverse Engineering', group: 'Binary & Cloud', Icon: Cpu },
  { id: 'malware-analysis', label: 'Malware Analysis', group: 'Binary & Cloud', Icon: Biohazard },
  { id: 'mobile-security', label: 'Mobile Security', group: 'Binary & Cloud', Icon: Smartphone },
  { id: 'cloud-security', label: 'Cloud Security', group: 'Binary & Cloud', Icon: Cloud },

  { id: 'ai-assistant', label: 'AI Assistant', group: 'Intelligence & Ops', Icon: Brain },
  { id: 'vulnerabilities', label: 'Vulnerability Management', group: 'Intelligence & Ops', Icon: ShieldAlert },
  { id: 'reports', label: 'Reports', group: 'Intelligence & Ops', Icon: FileText },
  { id: 'integrations', label: 'Integrations', group: 'Intelligence & Ops', Icon: Plug },
  { id: 'settings', label: 'Settings', group: 'Intelligence & Ops', Icon: Settings },
];

const GROUPS = ['Command', 'Assessments', 'Binary & Cloud', 'Intelligence & Ops'];

export default function App() {
  const [fbUser, setFbUser] = useState<FirebaseUser | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [activeNav, setActiveNav] = useState<NavModule>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [lang, setLang] = useState<AppLanguage>(() => {
    try {
      return localStorage.getItem('cybermind_lang') === 'ar' ? 'ar' : 'en';
    } catch {
      return 'en';
    }
  });

  const handleSetLang = (next: AppLanguage) => {
    setLang(next);
    try {
      localStorage.setItem('cybermind_lang', next);
    } catch {
      // ignore storage errors
    }
  };

  const [projects, setProjects] = useState<Project[]>([]);
  const [activeProjectId, setActiveProjectId] = useState<number | null>(null);
  const [dashboard, setDashboard] = useState<DashboardPayload | null>(null);
  const [dashLoading, setDashLoading] = useState(false);
  const [dashError, setDashError] = useState('');

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (u) => {
      setFbUser(u);
      setAuthReady(true);
      if (!u) {
        setProfile(null);
        setProjects([]);
        setDashboard(null);
      }
    });
    return () => unsub();
  }, []);

  const loadWorkspace = useCallback(async (projectIdOverride?: number | null) => {
    if (!auth.currentUser) return;
    setDashLoading(true);
    setDashError('');
    try {
      const [meRes, projRes] = await Promise.all([
        authFetch('/api/auth/me'),
        authFetch('/api/projects'),
      ]);

      const meData = await meRes.json();
      const projData = await projRes.json();

      if (!meRes.ok) throw new Error(meData.error || 'Failed to verify user session');
      if (!projRes.ok) throw new Error(projData.error || 'Failed to load projects');

      setProfile(meData.user);
      const projList = (projData.projects ?? []) as Project[];
      setProjects(projList);

      const resolvedProjectId =
        projectIdOverride !== undefined
          ? projectIdOverride
          : activeProjectId && projList.some((p) => p.id === activeProjectId)
            ? activeProjectId
            : projList[0]?.id ?? null;

      if (resolvedProjectId !== activeProjectId) {
        setActiveProjectId(resolvedProjectId);
      }

      const dashUrl = resolvedProjectId
        ? `/api/dashboard?projectId=${resolvedProjectId}`
        : '/api/dashboard';
      const dashRes = await authFetch(dashUrl);
      const dashData = await dashRes.json();
      if (!dashRes.ok) throw new Error(dashData.error || 'Failed to load dashboard telemetry');
      setDashboard(dashData);
    } catch (err) {
      setDashError(err instanceof Error ? err.message : 'Workspace initialization failed');
    } finally {
      setDashLoading(false);
    }
  }, [activeProjectId]);

  useEffect(() => {
    if (fbUser) {
      loadWorkspace();
    }
  }, [fbUser]);

  const handleSelectProject = (id: number | null) => {
    setActiveProjectId(id);
    loadWorkspace(id);
  };

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#0B0F17] flex items-center justify-center text-sm text-slate-400">
        Initializing CyberMind AI Control Plane...
      </div>
    );
  }

  if (!fbUser) {
    return <AuthScreen />;
  }

  const activeProject = projects.find((p) => p.id === activeProjectId) ?? null;
  const activeNavItem = NAV_ITEMS.find((n) => n.id === activeNav) ?? NAV_ITEMS[0];
  const t = UI_TEXT[lang];
  const isRtl = lang === 'ar';

  const renderContent = () => {
    switch (activeNav) {
      case 'dashboard':
        return (
          <DashboardModule
            dashboard={dashboard}
            loading={dashLoading}
            error={dashError}
            activeProject={activeProject}
            lang={lang}
            onRefresh={() => loadWorkspace(activeProjectId)}
            onNavigate={setActiveNav}
          />
        );
      case 'projects':
        return (
          <ProjectsModule
            projects={projects}
            activeProjectId={activeProjectId}
            lang={lang}
            onSelectProject={(id) => handleSelectProject(id)}
            onRefresh={() => loadWorkspace(activeProjectId)}
          />
        );
      case 'asset-discovery':
      case 'web-security':
      case 'bug-bounty':
      case 'api-security':
      case 'network-security':
        return (
          <SecurityScannersModule
            mode={activeNav}
            activeProject={activeProject}
            lang={lang}
            onRefreshDashboard={() => loadWorkspace(activeProjectId)}
            onNavigate={setActiveNav}
          />
        );
      case 'reverse-engineering':
      case 'malware-analysis':
      case 'mobile-security':
      case 'cloud-security':
        return (
          <BinaryAndCloudModule
            mode={activeNav}
            activeProject={activeProject}
            onRefreshDashboard={() => loadWorkspace(activeProjectId)}
            onNavigate={setActiveNav}
          />
        );
      case 'vulnerabilities':
      case 'ai-assistant':
        return (
          <VulnerabilityAndAiModule
            mode={activeNav}
            activeProject={activeProject}
            lang={lang}
            onRefreshDashboard={() => loadWorkspace(activeProjectId)}
          />
        );
      case 'reports':
      case 'integrations':
      case 'settings':
        return (
          <ReportsAndAdminModule
            mode={activeNav}
            activeProject={activeProject}
            lang={lang}
            currentUser={
              profile ?? {
                id: 0,
                uid: fbUser.uid,
                email: fbUser.email ?? '',
                displayName: fbUser.displayName ?? 'Analyst',
                role: 'Security Analyst',
                mfaEnabled: false,
              }
            }
            onRefreshDashboard={() => loadWorkspace(activeProjectId)}
            onRefreshUser={() => loadWorkspace(activeProjectId)}
          />
        );
    }
  };

  return (
    <div dir={isRtl ? 'rtl' : 'ltr'} className="min-h-screen bg-[#0B0F17] text-slate-100 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          onClick={() => setMobileMenuOpen(false)}
          className="fixed inset-0 bg-black/60 z-30 lg:hidden"
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed lg:static inset-y-0 ${isRtl ? 'right-0' : 'left-0'} z-40 w-64 shrink-0 bg-[#0E1420] border-e border-slate-800 flex flex-col transition-transform duration-150 ${
          mobileMenuOpen
            ? 'translate-x-0'
            : isRtl
              ? 'translate-x-full lg:translate-x-0'
              : '-translate-x-full lg:translate-x-0'
        }`}
      >
        <div className="h-14 px-5 border-b border-slate-800 flex items-center justify-between shrink-0">
          <div className="flex items-center gap-2.5">
            <Shield className="w-5 h-5 text-blue-500 shrink-0" />
            <span className="font-display text-base font-bold tracking-tight text-white whitespace-nowrap">
              CyberMind AI
            </span>
          </div>
          <button
            onClick={() => setMobileMenuOpen(false)}
            className="lg:hidden text-slate-400 hover:text-white cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {GROUPS.map((group) => (
            <div key={group}>
              <div className="px-3 mb-1.5 text-[11px] font-medium text-slate-500">
                {GROUP_LABELS[lang][group] ?? group}
              </div>
              <div className="space-y-0.5">
                {NAV_ITEMS.filter((item) => item.group === group).map((item) => {
                  const Icon = item.Icon;
                  const active = activeNav === item.id;
                  return (
                    <button
                      key={item.id}
                      onClick={() => {
                        setActiveNav(item.id);
                        setMobileMenuOpen(false);
                      }}
                      className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                        active
                          ? 'bg-blue-600/15 text-blue-400 border border-blue-500/30'
                          : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50 border border-transparent'
                      }`}
                    >
                      <Icon className="w-4 h-4 shrink-0" />
                      <span className="truncate">{NAV_LABELS[lang][item.id]}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="px-3.5 py-2.5 border-t border-slate-800 flex items-center justify-between gap-2 shrink-0">
          <span className="text-[11px] text-slate-400">{lang === 'ar' ? 'اللغة' : 'Language'}</span>
          <div className="inline-flex rounded-md border border-slate-800 bg-[#0B0F17] p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => handleSetLang('en')}
              className={`px-2 py-0.5 rounded cursor-pointer font-medium ${
                lang === 'en' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              EN
            </button>
            <button
              type="button"
              onClick={() => handleSetLang('ar')}
              className={`px-2 py-0.5 rounded cursor-pointer font-medium ${
                lang === 'ar' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              AR
            </button>
          </div>
        </div>

        <div className="p-3.5 border-t border-slate-800 text-xs flex items-center justify-between gap-2 shrink-0">
          <div className="min-w-0">
            <div className="font-medium text-slate-200 truncate">
              {profile?.displayName ?? fbUser.displayName ?? 'Analyst'}
            </div>
            <div className="text-[11px] text-slate-500 truncate">{profile?.role ?? 'Security Analyst'}</div>
          </div>
          <button
            onClick={() => logOut()}
            title={t.signOut}
            className="p-2 rounded-md text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer shrink-0"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 px-6 border-b border-slate-800 bg-[#0B0F17] flex items-center justify-between gap-8 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 rounded-md text-slate-400 hover:text-white cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-xs text-slate-400 flex items-center gap-2 truncate">
              <span className="font-medium text-slate-300 whitespace-nowrap">CyberMind AI</span>
              <span aria-hidden="true">/</span>
              <span className="text-white font-medium whitespace-nowrap truncate">
                {NAV_LABELS[lang][activeNavItem.id]}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <select
              aria-label="Active Project Scope"
              value={activeProjectId ?? ''}
              onChange={(e) => handleSelectProject(e.target.value ? Number(e.target.value) : null)}
              className="px-3 py-1.5 rounded-md bg-[#111827] border border-slate-800 text-xs text-slate-200 max-w-[220px] truncate focus:outline-none focus:border-blue-500"
            >
              <option value="">{t.allProjectsScope}</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
            <button
              onClick={() => setActiveNav('projects')}
              className="hidden sm:inline-flex px-3.5 py-1.5 rounded-md bg-blue-600 hover:bg-blue-500 text-xs font-medium text-white cursor-pointer whitespace-nowrap shrink-0"
            >
              {t.manageScope}
            </button>
          </div>
        </header>

        <main className="flex-1 p-6 max-w-[1400px] w-full mx-auto">{renderContent()}</main>
      </div>
    </div>
  );
}
