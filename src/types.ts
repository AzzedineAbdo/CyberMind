export type NavModule =
  | 'dashboard'
  | 'projects'
  | 'asset-discovery'
  | 'web-security'
  | 'bug-bounty'
  | 'api-security'
  | 'network-security'
  | 'reverse-engineering'
  | 'malware-analysis'
  | 'mobile-security'
  | 'cloud-security'
  | 'ai-assistant'
  | 'vulnerabilities'
  | 'reports'
  | 'integrations'
  | 'settings';

export type UserRole =
  | 'Administrator'
  | 'Security Analyst'
  | 'Penetration Tester'
  | 'Developer'
  | 'Read-Only Auditor';

export type AppLanguage = 'en' | 'ar';

export type ServerStack =
  | 'nginx'
  | 'apache'
  | 'cloudflare'
  | 'express'
  | 'nextjs'
  | 'wordpress'
  | 'generic';

export interface UserProfile {
  id: number;
  uid: string;
  email: string;
  displayName: string;
  role: UserRole;
  mfaEnabled: boolean;
  lastLoginAt?: string;
}

export interface Project {
  id: number;
  ownerUserId: number;
  name: string;
  description: string;
  organization: string;
  authorizedDomains: string[];
  authorizedIpRanges: string[];
  approvedMethods: string[];
  authorizationEvidence: string;
  scopeExpiresAt: string;
  status: string;
  createdAt: string;
}

export interface Asset {
  id: number;
  projectId: number;
  assetType: string;
  identifier: string;
  environment: string;
  criticality: string;
  technologies: string[];
  openPorts: Array<{ port: number; service: string; state: string; banner?: string }>;
  metadata: Record<string, unknown>;
  discoveredBy: string;
  lastSeenAt: string;
}

export interface ScanRecord {
  id: number;
  projectId: number;
  module: string;
  toolName: string;
  target: string;
  status: string;
  progress: number;
  findingsCount: number;
  summary: Record<string, unknown>;
  rawOutput: string;
  startedAt: string;
  completedAt: string | null;
}

export interface AiVulnAnalysis {
  plainLanguageExplanation: string;
  technicalExplanation: string;
  cvssRationale: string;
  cweReference: string;
  owaspCategory: string;
  exploitabilityAssessment: string;
  businessImpact: string;
  falsePositiveLikelihood: 'Low' | 'Medium' | 'High';
  falsePositiveReasoning: string;
  priorityScore: number;
  remediationSteps: string[];
  secureCodeExample: string;
  verifiedVsAssumptions: string;
}

export interface Vulnerability {
  id: number;
  projectId: number;
  scanId: number | null;
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
  cvssScore: string;
  cveId: string;
  cweId: string;
  owaspCategory: string;
  affectedAsset: string;
  module: string;
  sourceTool: string;
  status: 'New' | 'Confirmed' | 'False Positive' | 'In Progress' | 'Remediated' | 'Accepted Risk';
  description: string;
  technicalDetails: string;
  evidence: string;
  reproductionSteps: string;
  remediation: string;
  references: string[];
  aiAnalysis: AiVulnAnalysis | null;
  assignedTo: string;
  riskAcceptanceReason: string;
  discoveredAt: string;
  resolvedAt: string | null;
}

export interface BountyProgram {
  id: number;
  projectId: number;
  programName: string;
  platform: string;
  inScopeAssets: string[];
  outOfScopeAssets: string[];
  bountyRange: string;
  notes: string;
  createdAt: string;
}

export interface ApiSpecRecord {
  id: number;
  projectId: number;
  name: string;
  specType: string;
  baseUrl: string;
  endpointsCount: number;
  parsedEndpoints: Array<{
    method: string;
    path: string;
    summary: string;
    authenticated: boolean;
    authSchemes: string[];
    riskTags: string[];
  }>;
  createdAt: string;
}

export interface ArtifactAnalysis {
  id: number;
  projectId: number;
  module: string;
  fileName: string;
  fileSize: number;
  fileFormat: string;
  sha256: string;
  sha1: string;
  md5: string;
  extractedMetadata: Record<string, unknown>;
  iocs: {
    urls?: string[];
    ips?: string[];
    domains?: string[];
    emails?: string[];
    suspiciousApis?: string[];
    secretMatches?: Array<{ type: string; preview: string }>;
  };
  findingsSummary: string;
  createdAt: string;
}

export interface SecurityReport {
  id: number;
  projectId: number;
  title: string;
  reportType: string;
  executiveSummary: string;
  vulnerabilityCount: number;
  contentJson: {
    project?: {
      name: string;
      organization: string;
      authorizedDomains: string[];
      authorizedIpRanges: string[];
      scopeExpiresAt: string;
    };
    generatedBy?: string;
    generatedAt?: string;
    vulnerabilities?: Vulnerability[];
  };
  createdAt: string;
}

export interface ToolAdapterStatus {
  toolKey: string;
  displayName: string;
  category: string;
  binaryName: string;
  installed: boolean;
  version: string;
  integrationMode: string;
  notes: string;
}

export interface AuditLogEntry {
  id: number;
  userEmail: string;
  action: string;
  resourceType: string;
  resourceId: string;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface DashboardPayload {
  stats: {
    totalProjects: number;
    authorizedTargets: number;
    registeredAssets: number;
    activeScans: number;
    completedScans: number;
    totalScans: number;
    criticalVulns: number;
    highVulns: number;
    mediumVulns: number;
    lowVulns: number;
    infoVulns: number;
    falsePositives: number;
    falsePositiveRate: number;
    remediatedVulns: number;
    remediationProgress: number;
    totalFindings: number;
  };
  severityBreakdown: Record<string, number>;
  statusBreakdown: Record<string, number>;
  moduleBreakdown: Record<string, number>;
  recentScans: ScanRecord[];
  recentVulnerabilities: Vulnerability[];
  recentActivities: AuditLogEntry[];
}
