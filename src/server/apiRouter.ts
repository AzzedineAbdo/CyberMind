import { Router } from 'express';
import { and, desc, eq, inArray } from 'drizzle-orm';
import { db } from '../db/index.ts';
import {
  apiSpecs,
  artifactAnalyses,
  assets,
  auditLogs,
  bountyPrograms,
  integrationConfigs,
  projects,
  reports,
  scans,
  users,
  vulnerabilities,
} from '../db/schema.ts';
import { requireAuth, requireRole, type AuthRequest, type UserRole } from '../middleware/auth.ts';
import { recordAuditLog, validateAuthorizedTarget, type ProjectScope } from './scopeGuard.ts';
import { runWebSecurityAssessment, type NormalizedFinding } from './scanners/webScanner.ts';
import { runAssetDiscovery, runNetworkPortAssessment } from './scanners/assetAndNetworkScanner.ts';
import { auditApiSpecification } from './scanners/apiAuditor.ts';
import { analyzeStaticArtifact } from './scanners/binaryAndMalwareLab.ts';
import { auditCloudConfiguration } from './scanners/cloudAuditor.ts';
import { inspectInstalledTools, parseExternalToolReport } from './scanners/toolImporters.ts';
import {
  AiUpstreamError,
  analyzeVulnerabilityWithAi,
  chatWithSecurityAssistant,
  correlateProjectFindingsWithAi,
  generateExecutiveSummaryWithAi,
} from './aiEngine.ts';

export const apiRouter = Router();

// Simple sliding-window rate limiter for scan & AI endpoints
const rateBuckets = new Map<string, number[]>();
function checkRateLimit(key: string, maxRequests = 30, windowMs = 60_000): boolean {
  const now = Date.now();
  const timestamps = (rateBuckets.get(key) ?? []).filter((t) => now - t < windowMs);
  if (timestamps.length >= maxRequests) {
    rateBuckets.set(key, timestamps);
    return false;
  }
  timestamps.push(now);
  rateBuckets.set(key, timestamps);
  return true;
}

function parsePositiveId(raw: string | string[] | undefined): number | null {
  const s = Array.isArray(raw) ? raw[0] : raw;
  if (!s) return null;
  const n = Number(s);
  return Number.isInteger(n) && n > 0 ? n : null;
}

async function insertFindingsWithDedupe(
  projectId: number,
  scanId: number | null,
  findings: NormalizedFinding[],
): Promise<number> {
  if (findings.length === 0) return 0;

  const existing = await db
    .select({
      title: vulnerabilities.title,
      affectedAsset: vulnerabilities.affectedAsset,
      status: vulnerabilities.status,
    })
    .from(vulnerabilities)
    .where(eq(vulnerabilities.projectId, projectId));

  const existingKeys = new Set(
    existing
      .filter((e) => e.status !== 'Remediated')
      .map((e) => `${e.title.toLowerCase()}::${e.affectedAsset.toLowerCase()}`),
  );

  const toInsert = findings.filter((f) => {
    const key = `${f.title.toLowerCase()}::${f.affectedAsset.toLowerCase()}`;
    if (existingKeys.has(key)) return false;
    existingKeys.add(key);
    return true;
  });

  if (toInsert.length === 0) return 0;

  await db.insert(vulnerabilities).values(
    toInsert.map((f) => ({
      projectId,
      scanId,
      title: f.title,
      severity: f.severity,
      cvssScore: f.cvssScore,
      cveId: f.cveId,
      cweId: f.cweId,
      owaspCategory: f.owaspCategory,
      affectedAsset: f.affectedAsset,
      module: f.module,
      sourceTool: f.sourceTool,
      status: 'New',
      description: f.description,
      technicalDetails: f.technicalDetails,
      evidence: f.evidence,
      reproductionSteps: f.reproductionSteps,
      remediation: f.remediation,
      references: f.references,
    })),
  );

  return toInsert.length;
}

async function getProjectForScope(projectId: number): Promise<ProjectScope | null> {
  const rows = await db.select().from(projects).where(eq(projects.id, projectId)).limit(1);
  if (rows.length === 0) return null;
  const p = rows[0];
  return {
    id: p.id,
    name: p.name,
    status: p.status,
    authorizedDomains: p.authorizedDomains,
    authorizedIpRanges: p.authorizedIpRanges,
    approvedMethods: p.approvedMethods,
    authorizationEvidence: p.authorizationEvidence,
    scopeExpiresAt: p.scopeExpiresAt,
  };
}

// Health check
apiRouter.get('/health', (_req, res) => {
  res.json({ ok: true, service: 'CyberMind AI Control Plane' });
});

// Auth & RBAC Profile
apiRouter.get('/auth/me', requireAuth, async (req: AuthRequest, res) => {
  res.json({ user: req.dbUser });
});

apiRouter.patch('/auth/me', requireAuth, async (req: AuthRequest, res) => {
  try {
    const { displayName, mfaEnabled } = req.body as { displayName?: string; mfaEnabled?: boolean };
    const updates: Partial<{ displayName: string; mfaEnabled: boolean }> = {};
    if (typeof displayName === 'string' && displayName.trim().length > 0) {
      updates.displayName = displayName.trim().slice(0, 80);
    }
    if (typeof mfaEnabled === 'boolean') {
      updates.mfaEnabled = mfaEnabled;
    }
    const updated = await db
      .update(users)
      .set(updates)
      .where(eq(users.id, req.dbUser!.id))
      .returning();

    await recordAuditLog({
      userId: req.dbUser!.id,
      userEmail: req.dbUser!.email,
      action: 'UPDATE_PROFILE',
      resourceType: 'User',
      resourceId: req.dbUser!.id,
      details: updates,
      ipAddress: req.ip ?? '',
    });

    res.json({ user: updated[0] });
  } catch (error) {
    console.error('Profile update failed:', error);
    res.status(500).json({ error: 'Failed to update user profile.' });
  }
});

apiRouter.get('/users', requireAuth, async (_req: AuthRequest, res) => {
  try {
    const rows = await db
      .select({
        id: users.id,
        email: users.email,
        displayName: users.displayName,
        role: users.role,
        mfaEnabled: users.mfaEnabled,
        lastLoginAt: users.lastLoginAt,
      })
      .from(users)
      .orderBy(desc(users.lastLoginAt));
    res.json({ users: rows });
  } catch (error) {
    console.error('List users error:', error);
    res.status(500).json({ error: 'Failed to load workspace users.' });
  }
});

apiRouter.patch(
  '/users/:id/role',
  requireAuth,
  requireRole(['Administrator']),
  async (req: AuthRequest, res) => {
    try {
      const targetId = parsePositiveId(req.params.id);
      const { role } = req.body as { role?: UserRole };
      const validRoles: UserRole[] = [
        'Administrator',
        'Security Analyst',
        'Penetration Tester',
        'Developer',
        'Read-Only Auditor',
      ];
      if (!targetId || !role || !validRoles.includes(role)) {
        res.status(400).json({ error: 'Valid user ID and RBAC role are required.' });
        return;
      }

      const updated = await db
        .update(users)
        .set({ role })
        .where(eq(users.id, targetId))
        .returning({
          id: users.id,
          email: users.email,
          displayName: users.displayName,
          role: users.role,
        });

      if (updated.length === 0) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }

      await recordAuditLog({
        userId: req.dbUser!.id,
        userEmail: req.dbUser!.email,
        action: 'UPDATE_USER_ROLE',
        resourceType: 'User',
        resourceId: targetId,
        details: { newRole: role },
        ipAddress: req.ip ?? '',
      });

      res.json({ user: updated[0] });
    } catch (error) {
      console.error('Update role error:', error);
      res.status(500).json({ error: 'Failed to update user role.' });
    }
  },
);

// Dashboard Metrics
apiRouter.get('/dashboard', requireAuth, async (req: AuthRequest, res) => {
  try {
    const projectIdParam = req.query.projectId ? Number(req.query.projectId) : null;

    const allProjects = await db.select().from(projects).orderBy(desc(projects.createdAt));
    const allAssets = projectIdParam
      ? await db.select().from(assets).where(eq(assets.projectId, projectIdParam))
      : await db.select().from(assets);
    const allScans = projectIdParam
      ? await db.select().from(scans).where(eq(scans.projectId, projectIdParam)).orderBy(desc(scans.startedAt))
      : await db.select().from(scans).orderBy(desc(scans.startedAt));
    const allVulns = projectIdParam
      ? await db.select().from(vulnerabilities).where(eq(vulnerabilities.projectId, projectIdParam)).orderBy(desc(vulnerabilities.discoveredAt))
      : await db.select().from(vulnerabilities).orderBy(desc(vulnerabilities.discoveredAt));
    const recentAudits = await db.select().from(auditLogs).orderBy(desc(auditLogs.createdAt)).limit(15);

    const authorizedTargetsCount = allProjects.reduce(
      (sum, p) => sum + (p.authorizedDomains?.length ?? 0) + (p.authorizedIpRanges?.length ?? 0),
      0,
    );

    const severityCounts = {
      Critical: 0,
      High: 0,
      Medium: 0,
      Low: 0,
      Informational: 0,
    };
    const statusCounts: Record<string, number> = {};
    const moduleCounts: Record<string, number> = {};

    for (const v of allVulns) {
      if (v.status !== 'False Positive' && v.status !== 'Remediated') {
        if (v.severity in severityCounts) {
          severityCounts[v.severity as keyof typeof severityCounts] += 1;
        }
      }
      statusCounts[v.status] = (statusCounts[v.status] ?? 0) + 1;
      moduleCounts[v.module] = (moduleCounts[v.module] ?? 0) + 1;
    }

    const totalVulns = allVulns.length;
    const falsePositives = statusCounts['False Positive'] ?? 0;
    const remediated = statusCounts['Remediated'] ?? 0;
    const actionableTotal = Math.max(totalVulns - falsePositives, 0);
    const remediationProgress =
      actionableTotal > 0 ? Math.round((remediated / actionableTotal) * 100) : 0;

    res.json({
      stats: {
        totalProjects: allProjects.length,
        authorizedTargets: authorizedTargetsCount,
        registeredAssets: allAssets.length,
        activeScans: allScans.filter((s) => s.status === 'Running' || s.status === 'Queued').length,
        completedScans: allScans.filter((s) => s.status === 'Completed').length,
        totalScans: allScans.length,
        criticalVulns: severityCounts.Critical,
        highVulns: severityCounts.High,
        mediumVulns: severityCounts.Medium,
        lowVulns: severityCounts.Low,
        infoVulns: severityCounts.Informational,
        falsePositives,
        falsePositiveRate: totalVulns > 0 ? Math.round((falsePositives / totalVulns) * 100) : 0,
        remediatedVulns: remediated,
        remediationProgress,
        totalFindings: totalVulns,
      },
      severityBreakdown: severityCounts,
      statusBreakdown: statusCounts,
      moduleBreakdown: moduleCounts,
      recentScans: allScans.slice(0, 8),
      recentVulnerabilities: allVulns.slice(0, 8),
      recentActivities: recentAudits,
    });
  } catch (error) {
    console.error('Dashboard load error:', error);
    res.status(500).json({ error: 'Failed to load dashboard metrics.' });
  }
});

// Projects & Scope Management
apiRouter.get('/projects', requireAuth, async (_req: AuthRequest, res) => {
  try {
    const rows = await db.select().from(projects).orderBy(desc(projects.createdAt));
    res.json({ projects: rows });
  } catch (error) {
    console.error('List projects error:', error);
    res.status(500).json({ error: 'Failed to load projects.' });
  }
});

apiRouter.post(
  '/projects',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester']),
  async (req: AuthRequest, res) => {
    try {
      const {
        name,
        description,
        organization,
        authorizedDomains,
        authorizedIpRanges,
        approvedMethods,
        authorizationEvidence,
        scopeExpiresAt,
      } = req.body as {
        name?: string;
        description?: string;
        organization?: string;
        authorizedDomains?: string[];
        authorizedIpRanges?: string[];
        approvedMethods?: string[];
        authorizationEvidence?: string;
        scopeExpiresAt?: string;
      };

      if (!name?.trim() || !organization?.trim() || !authorizationEvidence?.trim()) {
        res.status(400).json({
          error: 'Project name, client organization, and written authorization evidence are required.',
        });
        return;
      }

      const domains = Array.isArray(authorizedDomains)
        ? authorizedDomains.map((d) => d.trim().toLowerCase()).filter(Boolean)
        : [];
      const ips = Array.isArray(authorizedIpRanges)
        ? authorizedIpRanges.map((ip) => ip.trim()).filter(Boolean)
        : [];

      if (domains.length === 0 && ips.length === 0) {
        res.status(400).json({
          error: 'At least one authorized domain or IP range is required to establish scope.',
        });
        return;
      }

      const expiresDate = scopeExpiresAt ? new Date(scopeExpiresAt) : new Date(Date.now() + 90 * 86400_000);
      if (Number.isNaN(expiresDate.getTime())) {
        res.status(400).json({ error: 'Invalid scope expiration date.' });
        return;
      }

      const inserted = await db
        .insert(projects)
        .values({
          ownerUserId: req.dbUser!.id,
          name: name.trim(),
          description: (description ?? '').trim(),
          organization: organization.trim(),
          authorizedDomains: domains,
          authorizedIpRanges: ips,
          approvedMethods:
            Array.isArray(approvedMethods) && approvedMethods.length > 0
              ? approvedMethods
              : ['Passive Reconnaissance', 'Web Assessment', 'API Assessment'],
          authorizationEvidence: authorizationEvidence.trim(),
          scopeExpiresAt: expiresDate,
          status: 'Active',
        })
        .returning();

      await recordAuditLog({
        userId: req.dbUser!.id,
        userEmail: req.dbUser!.email,
        action: 'CREATE_PROJECT',
        resourceType: 'Project',
        resourceId: inserted[0].id,
        details: { name: inserted[0].name, domains, ips },
        ipAddress: req.ip ?? '',
      });

      res.status(201).json({ project: inserted[0] });
    } catch (error) {
      console.error('Create project error:', error);
      res.status(500).json({ error: 'Failed to create project.' });
    }
  },
);

apiRouter.patch(
  '/projects/:id',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester']),
  async (req: AuthRequest, res) => {
    try {
      const id = parsePositiveId(req.params.id);
      if (!id) {
        res.status(400).json({ error: 'Invalid project ID.' });
        return;
      }
      const { status, authorizedDomains, authorizedIpRanges, approvedMethods, scopeExpiresAt } = req.body as {
        status?: string;
        authorizedDomains?: string[];
        authorizedIpRanges?: string[];
        approvedMethods?: string[];
        scopeExpiresAt?: string;
      };
      const updates: Record<string, unknown> = {};
      if (status && ['Active', 'Expired', 'Archived'].includes(status)) updates.status = status;
      if (Array.isArray(authorizedDomains)) updates.authorizedDomains = authorizedDomains.map((d) => d.trim()).filter(Boolean);
      if (Array.isArray(authorizedIpRanges)) updates.authorizedIpRanges = authorizedIpRanges.map((i) => i.trim()).filter(Boolean);
      if (Array.isArray(approvedMethods)) updates.approvedMethods = approvedMethods;
      if (scopeExpiresAt) updates.scopeExpiresAt = new Date(scopeExpiresAt);

      const updated = await db.update(projects).set(updates).where(eq(projects.id, id)).returning();
      if (updated.length === 0) {
        res.status(404).json({ error: 'Project not found.' });
        return;
      }
      await recordAuditLog({
        userId: req.dbUser!.id,
        userEmail: req.dbUser!.email,
        action: 'UPDATE_PROJECT_SCOPE',
        resourceType: 'Project',
        resourceId: id,
        details: updates,
        ipAddress: req.ip ?? '',
      });
      res.json({ project: updated[0] });
    } catch (error) {
      console.error('Update project error:', error);
      res.status(500).json({ error: 'Failed to update project.' });
    }
  },
);

apiRouter.delete(
  '/projects/:id',
  requireAuth,
  requireRole(['Administrator']),
  async (req: AuthRequest, res) => {
    try {
      const id = parsePositiveId(req.params.id);
      if (!id) {
        res.status(400).json({ error: 'Invalid project ID.' });
        return;
      }
      await db.delete(projects).where(eq(projects.id, id));
      await recordAuditLog({
        userId: req.dbUser!.id,
        userEmail: req.dbUser!.email,
        action: 'DELETE_PROJECT',
        resourceType: 'Project',
        resourceId: id,
        ipAddress: req.ip ?? '',
      });
      res.json({ ok: true });
    } catch (error) {
      console.error('Delete project error:', error);
      res.status(500).json({ error: 'Failed to delete project.' });
    }
  },
);

// Assets Inventory
apiRouter.get('/assets', requireAuth, async (req: AuthRequest, res) => {
  try {
    const projectId = req.query.projectId ? Number(req.query.projectId) : null;
    const rows = projectId
      ? await db.select().from(assets).where(eq(assets.projectId, projectId)).orderBy(desc(assets.lastSeenAt))
      : await db.select().from(assets).orderBy(desc(assets.lastSeenAt));
    res.json({ assets: rows });
  } catch (error) {
    console.error('List assets error:', error);
    res.status(500).json({ error: 'Failed to load asset inventory.' });
  }
});

apiRouter.post(
  '/assets',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester']),
  async (req: AuthRequest, res) => {
    try {
      const { projectId, assetType, identifier, environment, criticality } = req.body as {
        projectId?: number;
        assetType?: string;
        identifier?: string;
        environment?: string;
        criticality?: string;
      };
      if (!projectId || !assetType || !identifier?.trim()) {
        res.status(400).json({ error: 'projectId, assetType, and identifier are required.' });
        return;
      }
      const inserted = await db
        .insert(assets)
        .values({
          projectId,
          assetType,
          identifier: identifier.trim(),
          environment: environment || 'Production',
          criticality: criticality || 'High',
          discoveredBy: 'Manual Registration',
        })
        .returning();
      res.status(201).json({ asset: inserted[0] });
    } catch (error) {
      console.error('Create asset error:', error);
      res.status(500).json({ error: 'Failed to register asset.' });
    }
  },
);

apiRouter.delete(
  '/assets/:id',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst']),
  async (req: AuthRequest, res) => {
    try {
      const id = parsePositiveId(req.params.id);
      if (!id) {
        res.status(400).json({ error: 'Invalid asset ID.' });
        return;
      }
      await db.delete(assets).where(eq(assets.id, id));
      res.json({ ok: true });
    } catch (error) {
      console.error('Delete asset error:', error);
      res.status(500).json({ error: 'Failed to delete asset.' });
    }
  },
);

// Scans Management & Emergency Cancellation
apiRouter.get('/scans', requireAuth, async (req: AuthRequest, res) => {
  try {
    const projectId = req.query.projectId ? Number(req.query.projectId) : null;
    const rows = projectId
      ? await db.select().from(scans).where(eq(scans.projectId, projectId)).orderBy(desc(scans.startedAt))
      : await db.select().from(scans).orderBy(desc(scans.startedAt));
    res.json({ scans: rows });
  } catch (error) {
    console.error('List scans error:', error);
    res.status(500).json({ error: 'Failed to load scans.' });
  }
});

apiRouter.post(
  '/scans/:id/cancel',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester']),
  async (req: AuthRequest, res) => {
    try {
      const id = parsePositiveId(req.params.id);
      if (!id) {
        res.status(400).json({ error: 'Invalid scan ID.' });
        return;
      }
      const updated = await db
        .update(scans)
        .set({ status: 'Cancelled', completedAt: new Date() })
        .where(eq(scans.id, id))
        .returning();

      if (updated.length === 0) {
        res.status(404).json({ error: 'Scan not found.' });
        return;
      }
      await recordAuditLog({
        userId: req.dbUser!.id,
        userEmail: req.dbUser!.email,
        action: 'EMERGENCY_CANCEL_SCAN',
        resourceType: 'Scan',
        resourceId: id,
        ipAddress: req.ip ?? '',
      });
      res.json({ scan: updated[0] });
    } catch (error) {
      console.error('Cancel scan error:', error);
      res.status(500).json({ error: 'Failed to cancel scan.' });
    }
  },
);

// 1. Real Web Security Scan Endpoint
apiRouter.post(
  '/scans/web',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester']),
  async (req: AuthRequest, res) => {
    if (!checkRateLimit(`scan:${req.dbUser!.id}`, 25)) {
      res.status(429).json({ error: 'Rate limit exceeded. Wait briefly before launching another scan.' });
      return;
    }

    const { projectId, target, checkPassivePaths, checkTls, checkHttpRedirect } = req.body as {
      projectId?: number;
      target?: string;
      checkPassivePaths?: boolean;
      checkTls?: boolean;
      checkHttpRedirect?: boolean;
    };

    if (!projectId || !target?.trim()) {
      res.status(400).json({ error: 'projectId and target URL/domain are required.' });
      return;
    }

    try {
      const project = await getProjectForScope(projectId);
      if (!project) {
        res.status(404).json({ error: 'Project not found.' });
        return;
      }

      // Pre-validate authorization scope before creating scan record
      await validateAuthorizedTarget(project, target, 'Web Assessment');

      const [scanRow] = await db
        .insert(scans)
        .values({
          projectId,
          initiatedByUserId: req.dbUser!.id,
          module: 'Web Security',
          toolName: 'CyberMind Web & TLS Inspector',
          target: target.trim(),
          status: 'Running',
          progress: 20,
        })
        .returning();

      try {
        const result = await runWebSecurityAssessment(project, target, {
          checkPassivePaths,
          checkTls,
          checkHttpRedirect,
        });

        const insertedCount = await insertFindingsWithDedupe(projectId, scanRow.id, result.findings);

        // Register/update asset
        const hostname = new URL(result.finalUrl).hostname;
        const existingAsset = await db
          .select()
          .from(assets)
          .where(and(eq(assets.projectId, projectId), eq(assets.identifier, hostname)))
          .limit(1);

        if (existingAsset.length === 0) {
          await db.insert(assets).values({
            projectId,
            assetType: 'Domain',
            identifier: hostname,
            technologies: result.technologies,
            metadata: { statusCode: result.statusCode, tlsProtocol: result.tlsInfo.protocol ?? null },
            discoveredBy: 'Web Security Inspector',
          });
        } else {
          await db
            .update(assets)
            .set({
              technologies: result.technologies,
              lastSeenAt: new Date(),
            })
            .where(eq(assets.id, existingAsset[0].id));
        }

        const [completedScan] = await db
          .update(scans)
          .set({
            status: 'Completed',
            progress: 100,
            findingsCount: result.findings.length,
            summary: {
              finalUrl: result.finalUrl,
              statusCode: result.statusCode,
              responseTimeMs: result.responseTimeMs,
              technologies: result.technologies,
              tlsInfo: result.tlsInfo,
              headerChecks: result.headerChecks,
              discoveredPaths: result.discoveredPaths,
              newFindingsSaved: insertedCount,
            },
            rawOutput: result.rawOutput,
            completedAt: new Date(),
          })
          .where(eq(scans.id, scanRow.id))
          .returning();

        await recordAuditLog({
          userId: req.dbUser!.id,
          userEmail: req.dbUser!.email,
          action: 'RUN_WEB_ASSESSMENT',
          resourceType: 'Scan',
          resourceId: scanRow.id,
          details: { target, findings: result.findings.length, newSaved: insertedCount },
          ipAddress: req.ip ?? '',
        });

        res.json({ scan: completedScan, result });
      } catch (scanErr) {
        await db
          .update(scans)
          .set({
            status: 'Failed',
            rawOutput: scanErr instanceof Error ? scanErr.message : 'Scan execution failed',
            completedAt: new Date(),
          })
          .where(eq(scans.id, scanRow.id));
        throw scanErr;
      }
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Web security scan failed.';
      const status = msg.includes('OUT OF SCOPE') || msg.includes('blocked') || msg.includes('expired') ? 403 : 400;
      res.status(status).json({ error: msg });
    }
  },
);

// 2. Real Asset Discovery / Bug Bounty Recon Endpoint
apiRouter.post(
  '/scans/discovery',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester']),
  async (req: AuthRequest, res) => {
    if (!checkRateLimit(`scan:${req.dbUser!.id}`, 25)) {
      res.status(429).json({ error: 'Rate limit exceeded.' });
      return;
    }

    const { projectId, domain, queryCtLogs, moduleName } = req.body as {
      projectId?: number;
      domain?: string;
      queryCtLogs?: boolean;
      moduleName?: string;
    };

    if (!projectId || !domain?.trim()) {
      res.status(400).json({ error: 'projectId and authorized domain are required.' });
      return;
    }

    try {
      const project = await getProjectForScope(projectId);
      if (!project) {
        res.status(404).json({ error: 'Project not found.' });
        return;
      }

      await validateAuthorizedTarget(project, domain, 'Passive Reconnaissance');

      const [scanRow] = await db
        .insert(scans)
        .values({
          projectId,
          initiatedByUserId: req.dbUser!.id,
          module: moduleName || 'Asset Discovery',
          toolName: 'CyberMind DNS & CT-Log Recon',
          target: domain.trim(),
          status: 'Running',
          progress: 30,
        })
        .returning();

      const result = await runAssetDiscovery(project, domain, { queryCtLogs });
      const insertedCount = await insertFindingsWithDedupe(projectId, scanRow.id, result.findings);

      // Persist discovered subdomains as assets
      const existingAssets = await db
        .select({ identifier: assets.identifier })
        .from(assets)
        .where(eq(assets.projectId, projectId));
      const existingSet = new Set(existingAssets.map((a) => a.identifier.toLowerCase()));

      const toAdd = [result.domain, ...result.subdomains.slice(0, 40)].filter((id) => !existingSet.has(id.toLowerCase()));
      if (toAdd.length > 0) {
        await db.insert(assets).values(
          toAdd.map((identifier) => ({
            projectId,
            assetType: identifier === result.domain ? 'Domain' : 'Subdomain',
            identifier,
            environment: 'Production',
            criticality: identifier === result.domain ? 'High' : 'Medium',
            metadata: identifier === result.domain ? { aRecords: result.aRecords, mxRecords: result.mxRecords } : {},
            discoveredBy: 'DNS & CT-Log Recon',
          })),
        );
      }

      const [completedScan] = await db
        .update(scans)
        .set({
          status: 'Completed',
          progress: 100,
          findingsCount: result.findings.length,
          summary: {
            domain: result.domain,
            resolvedIp: result.resolvedIp,
            aRecords: result.aRecords,
            mxRecords: result.mxRecords,
            nsRecords: result.nsRecords,
            spfConfigured: result.spfConfigured,
            dmarcConfigured: result.dmarcConfigured,
            subdomainsDiscovered: result.subdomains.length,
            newAssetsAdded: toAdd.length,
            newFindingsSaved: insertedCount,
          },
          rawOutput: result.rawOutput,
          completedAt: new Date(),
        })
        .where(eq(scans.id, scanRow.id))
        .returning();

      await recordAuditLog({
        userId: req.dbUser!.id,
        userEmail: req.dbUser!.email,
        action: 'RUN_ASSET_DISCOVERY',
        resourceType: 'Scan',
        resourceId: scanRow.id,
        details: { domain: result.domain, subdomains: result.subdomains.length },
        ipAddress: req.ip ?? '',
      });

      res.json({ scan: completedScan, result });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Asset discovery failed.';
      const status = msg.includes('OUT OF SCOPE') || msg.includes('blocked') || msg.includes('expired') ? 403 : 400;
      res.status(status).json({ error: msg });
    }
  },
);

// 3. Real Authorized Network Port Assessment Endpoint
apiRouter.post(
  '/scans/network',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester']),
  async (req: AuthRequest, res) => {
    if (!checkRateLimit(`scan:${req.dbUser!.id}`, 15)) {
      res.status(429).json({ error: 'Rate limit exceeded.' });
      return;
    }

    const { projectId, target, ports, concurrency, rateDelayMs } = req.body as {
      projectId?: number;
      target?: string;
      ports?: number[];
      concurrency?: number;
      rateDelayMs?: number;
    };

    if (!projectId || !target?.trim()) {
      res.status(400).json({ error: 'projectId and authorized target host/IP are required.' });
      return;
    }

    try {
      const project = await getProjectForScope(projectId);
      if (!project) {
        res.status(404).json({ error: 'Project not found.' });
        return;
      }

      await validateAuthorizedTarget(project, target, 'Network Scanning');

      const [scanRow] = await db
        .insert(scans)
        .values({
          projectId,
          initiatedByUserId: req.dbUser!.id,
          module: 'Network Security',
          toolName: 'CyberMind Authorized TCP Probe',
          target: target.trim(),
          status: 'Running',
          progress: 25,
        })
        .returning();

      const portList =
        Array.isArray(ports) && ports.length > 0
          ? ports
          : [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443];

      const result = await runNetworkPortAssessment(project, target, portList, concurrency ?? 5, rateDelayMs ?? 40);
      const insertedCount = await insertFindingsWithDedupe(projectId, scanRow.id, result.findings);

      // Update asset openPorts
      const existingAsset = await db
        .select()
        .from(assets)
        .where(and(eq(assets.projectId, projectId), eq(assets.identifier, result.target)))
        .limit(1);

      if (existingAsset.length === 0) {
        await db.insert(assets).values({
          projectId,
          assetType: 'IP',
          identifier: result.target,
          openPorts: result.openPorts,
          metadata: { resolvedIp: result.resolvedIp },
          discoveredBy: 'Network TCP Probe',
        });
      } else {
        await db
          .update(assets)
          .set({ openPorts: result.openPorts, lastSeenAt: new Date() })
          .where(eq(assets.id, existingAsset[0].id));
      }

      const [completedScan] = await db
        .update(scans)
        .set({
          status: 'Completed',
          progress: 100,
          findingsCount: result.findings.length,
          summary: {
            target: result.target,
            resolvedIp: result.resolvedIp,
            portsScannedCount: result.portsScanned.length,
            openPorts: result.openPorts,
            newFindingsSaved: insertedCount,
          },
          rawOutput: result.rawOutput,
          completedAt: new Date(),
        })
        .where(eq(scans.id, scanRow.id))
        .returning();

      await recordAuditLog({
        userId: req.dbUser!.id,
        userEmail: req.dbUser!.email,
        action: 'RUN_NETWORK_SCAN',
        resourceType: 'Scan',
        resourceId: scanRow.id,
        details: { target: result.target, openPortsCount: result.openPorts.length },
        ipAddress: req.ip ?? '',
      });

      res.json({ scan: completedScan, result });
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Network assessment failed.';
      const status = msg.includes('OUT OF SCOPE') || msg.includes('blocked') || msg.includes('expired') ? 403 : 400;
      res.status(status).json({ error: msg });
    }
  },
);

// 4. Unified Full Authorized Domain Assessment (DNS/CT + Web/TLS/Headers + Common Ports)
apiRouter.post(
  '/scans/full',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester']),
  async (req: AuthRequest, res) => {
    if (!checkRateLimit(`scan:${req.dbUser!.id}`, 12)) {
      res.status(429).json({ error: 'Rate limit exceeded. Wait briefly before launching another full assessment.' });
      return;
    }

    const { projectId, target, includePortScan } = req.body as {
      projectId?: number;
      target?: string;
      includePortScan?: boolean;
    };

    if (!projectId || !target?.trim()) {
      res.status(400).json({ error: 'projectId and authorized target domain/URL are required.' });
      return;
    }

    try {
      const project = await getProjectForScope(projectId);
      if (!project) {
        res.status(404).json({ error: 'Project not found.' });
        return;
      }

      const validated = await validateAuthorizedTarget(project, target);
      const methods = project.approvedMethods ?? [];
      const hasAll = methods.length === 0 || methods.includes('Full Authorized Assessment');
      const allowDiscovery = hasAll || methods.includes('Passive Reconnaissance');
      const allowWeb = hasAll || methods.includes('Web Assessment');
      const allowNetwork = (includePortScan !== false) && (hasAll || methods.includes('Network Scanning'));

      if (!allowDiscovery && !allowWeb) {
        res.status(403).json({
          error: `Neither "Passive Reconnaissance" nor "Web Assessment" is approved for project "${project.name}".`,
        });
        return;
      }

      const [scanRow] = await db
        .insert(scans)
        .values({
          projectId,
          initiatedByUserId: req.dbUser!.id,
          module: 'Full Assessment',
          toolName: 'CyberMind Full Domain Suite',
          target: target.trim(),
          status: 'Running',
          progress: 15,
        })
        .returning();

      try {
        const skippedMethods: string[] = [];
        if (!allowDiscovery) skippedMethods.push('Passive Reconnaissance');
        if (!allowWeb) skippedMethods.push('Web Assessment');
        if (includePortScan !== false && !allowNetwork) skippedMethods.push('Network Scanning');

        const [discovery, web, network] = await Promise.all([
          allowDiscovery ? runAssetDiscovery(project, validated.hostname, { queryCtLogs: true }) : Promise.resolve(null),
          allowWeb
            ? runWebSecurityAssessment(project, target, {
                checkTls: true,
                checkPassivePaths: true,
                checkHttpRedirect: true,
              })
            : Promise.resolve(null),
          allowNetwork
            ? runNetworkPortAssessment(
                project,
                validated.hostname,
                [21, 22, 25, 80, 443, 3306, 5432, 8080, 8443],
                5,
                30,
              )
            : Promise.resolve(null),
        ]);

        const allFindings: NormalizedFinding[] = [
          ...(discovery?.findings ?? []),
          ...(web?.findings ?? []),
          ...(network?.findings ?? []),
        ];
        const newFindingsSaved = await insertFindingsWithDedupe(projectId, scanRow.id, allFindings);

        // Upsert primary asset with discovered technologies & open ports
        const hostname = web ? new URL(web.finalUrl).hostname : validated.hostname;
        const existingAsset = await db
          .select()
          .from(assets)
          .where(and(eq(assets.projectId, projectId), eq(assets.identifier, hostname)))
          .limit(1);

        if (existingAsset.length === 0) {
          await db.insert(assets).values({
            projectId,
            assetType: 'Domain',
            identifier: hostname,
            technologies: web?.technologies ?? [],
            openPorts: network?.openPorts ?? [],
            metadata: {
              resolvedIp: validated.resolvedIp,
              statusCode: web?.statusCode ?? null,
              tlsProtocol: web?.tlsInfo.protocol ?? null,
              detectedServerStack: web?.detectedServerStack ?? null,
            },
            discoveredBy: 'Full Domain Suite',
          });
        } else {
          await db
            .update(assets)
            .set({
              technologies: web?.technologies ?? existingAsset[0].technologies,
              openPorts: network?.openPorts ?? existingAsset[0].openPorts,
              lastSeenAt: new Date(),
            })
            .where(eq(assets.id, existingAsset[0].id));
        }

        // Persist discovered subdomains
        if (discovery && discovery.subdomains.length > 0) {
          const existingAll = await db
            .select({ identifier: assets.identifier })
            .from(assets)
            .where(eq(assets.projectId, projectId));
          const existingSet = new Set(existingAll.map((a) => a.identifier.toLowerCase()));
          const subToAdd = discovery.subdomains.slice(0, 30).filter((id) => !existingSet.has(id.toLowerCase()));
          if (subToAdd.length > 0) {
            await db.insert(assets).values(
              subToAdd.map((identifier) => ({
                projectId,
                assetType: 'Subdomain',
                identifier,
                environment: 'Production',
                criticality: 'Medium',
                discoveredBy: 'Full Domain Suite',
              })),
            );
          }
        }

        const rawOutput = [discovery?.rawOutput, web?.rawOutput, network?.rawOutput].filter(Boolean).join('\n\n');

        const [completedScan] = await db
          .update(scans)
          .set({
            status: 'Completed',
            progress: 100,
            findingsCount: allFindings.length,
            summary: {
              target: validated.hostname,
              resolvedIp: validated.resolvedIp,
              subdomainsDiscovered: discovery?.subdomains.length ?? 0,
              webStatusCode: web?.statusCode ?? null,
              detectedServerStack: web?.detectedServerStack ?? null,
              openPortsCount: network?.openPorts.length ?? 0,
              skippedMethods,
              newFindingsSaved,
            },
            rawOutput,
            completedAt: new Date(),
          })
          .where(eq(scans.id, scanRow.id))
          .returning();

        await recordAuditLog({
          userId: req.dbUser!.id,
          userEmail: req.dbUser!.email,
          action: 'RUN_FULL_ASSESSMENT',
          resourceType: 'Scan',
          resourceId: scanRow.id,
          details: {
            target: validated.hostname,
            findings: allFindings.length,
            newSaved: newFindingsSaved,
            skippedMethods,
          },
          ipAddress: req.ip ?? '',
        });

        res.json({
          scan: completedScan,
          discovery,
          web,
          network,
          skippedMethods,
          newFindingsSaved,
        });
      } catch (scanErr) {
        await db
          .update(scans)
          .set({
            status: 'Failed',
            rawOutput: scanErr instanceof Error ? scanErr.message : 'Full assessment failed',
            completedAt: new Date(),
          })
          .where(eq(scans.id, scanRow.id));
        throw scanErr;
      }
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'Full assessment failed.';
      const status = msg.includes('OUT OF SCOPE') || msg.includes('blocked') || msg.includes('expired') ? 403 : 400;
      res.status(status).json({ error: msg });
    }
  },
);

// Bug Bounty Programs
apiRouter.get('/bounty-programs', requireAuth, async (req: AuthRequest, res) => {
  try {
    const projectId = req.query.projectId ? Number(req.query.projectId) : null;
    const rows = projectId
      ? await db.select().from(bountyPrograms).where(eq(bountyPrograms.projectId, projectId)).orderBy(desc(bountyPrograms.createdAt))
      : await db.select().from(bountyPrograms).orderBy(desc(bountyPrograms.createdAt));
    res.json({ programs: rows });
  } catch (error) {
    console.error('List bounty programs error:', error);
    res.status(500).json({ error: 'Failed to load bug bounty programs.' });
  }
});

apiRouter.post(
  '/bounty-programs',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester']),
  async (req: AuthRequest, res) => {
    try {
      const { projectId, programName, platform, inScopeAssets, outOfScopeAssets, bountyRange, notes } = req.body as {
        projectId?: number;
        programName?: string;
        platform?: string;
        inScopeAssets?: string[];
        outOfScopeAssets?: string[];
        bountyRange?: string;
        notes?: string;
      };
      if (!projectId || !programName?.trim()) {
        res.status(400).json({ error: 'projectId and programName are required.' });
        return;
      }
      const inserted = await db
        .insert(bountyPrograms)
        .values({
          projectId,
          programName: programName.trim(),
          platform: platform || 'Private',
          inScopeAssets: inScopeAssets ?? [],
          outOfScopeAssets: outOfScopeAssets ?? [],
          bountyRange: bountyRange ?? '',
          notes: notes ?? '',
        })
        .returning();
      res.status(201).json({ program: inserted[0] });
    } catch (error) {
      console.error('Create bounty program error:', error);
      res.status(500).json({ error: 'Failed to create bug bounty program.' });
    }
  },
);

apiRouter.delete(
  '/bounty-programs/:id',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst']),
  async (req: AuthRequest, res) => {
    const id = parsePositiveId(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid program ID.' });
      return;
    }
    await db.delete(bountyPrograms).where(eq(bountyPrograms.id, id));
    res.json({ ok: true });
  },
);

// API Security Specs & Audits
apiRouter.get('/api-specs', requireAuth, async (req: AuthRequest, res) => {
  try {
    const projectId = req.query.projectId ? Number(req.query.projectId) : null;
    const rows = projectId
      ? await db.select().from(apiSpecs).where(eq(apiSpecs.projectId, projectId)).orderBy(desc(apiSpecs.createdAt))
      : await db.select().from(apiSpecs).orderBy(desc(apiSpecs.createdAt));
    res.json({ specs: rows });
  } catch (error) {
    console.error('List API specs error:', error);
    res.status(500).json({ error: 'Failed to load API specifications.' });
  }
});

apiRouter.post(
  '/api-specs/audit',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester', 'Developer']),
  async (req: AuthRequest, res) => {
    try {
      const { projectId, name, rawSpec } = req.body as {
        projectId?: number;
        name?: string;
        rawSpec?: string;
      };
      if (!projectId || !name?.trim() || !rawSpec?.trim()) {
        res.status(400).json({ error: 'projectId, spec name, and specification content are required.' });
        return;
      }

      const auditResult = auditApiSpecification(rawSpec, name.trim());
      const [specRow] = await db
        .insert(apiSpecs)
        .values({
          projectId,
          name: auditResult.title || name.trim(),
          specType: auditResult.specType,
          baseUrl: auditResult.baseUrl,
          endpointsCount: auditResult.endpoints.length,
          parsedEndpoints: auditResult.endpoints as unknown as Array<Record<string, unknown>>,
          rawSpec: rawSpec.slice(0, 200000),
        })
        .returning();

      const savedFindings = await insertFindingsWithDedupe(projectId, null, auditResult.findings);

      await recordAuditLog({
        userId: req.dbUser!.id,
        userEmail: req.dbUser!.email,
        action: 'AUDIT_API_SPEC',
        resourceType: 'ApiSpec',
        resourceId: specRow.id,
        details: { endpoints: auditResult.endpoints.length, findings: auditResult.findings.length },
        ipAddress: req.ip ?? '',
      });

      res.status(201).json({ spec: specRow, auditResult, savedFindings });
    } catch (error) {
      res.status(400).json({ error: error instanceof Error ? error.message : 'API specification audit failed.' });
    }
  },
);

apiRouter.delete(
  '/api-specs/:id',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst']),
  async (req: AuthRequest, res) => {
    const id = parsePositiveId(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid spec ID.' });
      return;
    }
    await db.delete(apiSpecs).where(eq(apiSpecs.id, id));
    res.json({ ok: true });
  },
);

// Binary, APK & Malware Static Analysis Lab (Isolated In-Memory Static Analysis Only)
apiRouter.get('/artifacts', requireAuth, async (req: AuthRequest, res) => {
  try {
    const projectId = req.query.projectId ? Number(req.query.projectId) : null;
    const module = req.query.module ? String(req.query.module) : null;
    let rows = projectId
      ? await db.select().from(artifactAnalyses).where(eq(artifactAnalyses.projectId, projectId)).orderBy(desc(artifactAnalyses.createdAt))
      : await db.select().from(artifactAnalyses).orderBy(desc(artifactAnalyses.createdAt));
    if (module) {
      rows = rows.filter((r) => r.module === module);
    }
    res.json({ artifacts: rows });
  } catch (error) {
    console.error('List artifacts error:', error);
    res.status(500).json({ error: 'Failed to load artifact analyses.' });
  }
});

apiRouter.post(
  '/artifacts/analyze',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester']),
  async (req: AuthRequest, res) => {
    try {
      const { projectId, module, fileName, base64Data } = req.body as {
        projectId?: number;
        module?: 'Reverse Engineering' | 'Malware Analysis' | 'Mobile Security';
        fileName?: string;
        base64Data?: string;
      };

      if (!projectId || !module || !fileName?.trim() || !base64Data) {
        res.status(400).json({ error: 'projectId, module, fileName, and file content are required.' });
        return;
      }

      const buf = Buffer.from(base64Data, 'base64');
      if (buf.length === 0 || buf.length > 15 * 1024 * 1024) {
        res.status(400).json({ error: 'File must be between 1 byte and 15 MB.' });
        return;
      }

      const safeFileName = fileName.trim().replace(/[^a-zA-Z0-9._-]/g, '_');
      const analysis = analyzeStaticArtifact(buf, safeFileName, module);
      const savedFindings = await insertFindingsWithDedupe(projectId, null, analysis.findings);

      const [savedArtifact] = await db
        .insert(artifactAnalyses)
        .values({
          projectId,
          module,
          fileName: safeFileName,
          fileSize: analysis.fileSize,
          fileFormat: analysis.fileFormat,
          sha256: analysis.sha256,
          sha1: analysis.sha1,
          md5: analysis.md5,
          extractedMetadata: {
            ...analysis.extractedMetadata,
            entropy: analysis.entropy,
            sampleStrings: analysis.sampleStrings,
          },
          iocs: analysis.iocs,
          findingsSummary: analysis.findingsSummary,
        })
        .returning();

      await recordAuditLog({
        userId: req.dbUser!.id,
        userEmail: req.dbUser!.email,
        action: 'STATIC_ARTIFACT_ANALYSIS',
        resourceType: 'Artifact',
        resourceId: savedArtifact.id,
        details: { module, fileName: safeFileName, sha256: analysis.sha256, findings: analysis.findings.length },
        ipAddress: req.ip ?? '',
      });

      res.status(201).json({ artifact: savedArtifact, analysis, savedFindings });
    } catch (error) {
      console.error('Artifact analysis error:', error);
      res.status(400).json({ error: error instanceof Error ? error.message : 'Static artifact analysis failed.' });
    }
  },
);

// Cloud Security Configuration Audit
apiRouter.post(
  '/cloud/audit',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester']),
  async (req: AuthRequest, res) => {
    try {
      const { projectId, provider, resourceName, configJson } = req.body as {
        projectId?: number;
        provider?: 'AWS' | 'Azure' | 'GCP';
        resourceName?: string;
        configJson?: string;
      };
      if (!projectId || !provider || !resourceName?.trim() || !configJson?.trim()) {
        res.status(400).json({ error: 'projectId, provider, resourceName, and configJson are required.' });
        return;
      }

      const audit = auditCloudConfiguration(provider, resourceName.trim(), configJson);
      const savedFindings = await insertFindingsWithDedupe(projectId, null, audit.findings);

      await db.insert(assets).values({
        projectId,
        assetType: 'CloudAccount',
        identifier: `${provider}:${resourceName.trim()}`,
        environment: 'Cloud',
        criticality: 'High',
        metadata: { provider, checksEvaluated: audit.checksEvaluated },
        discoveredBy: 'Cloud Posture Auditor',
      });

      await recordAuditLog({
        userId: req.dbUser!.id,
        userEmail: req.dbUser!.email,
        action: 'AUDIT_CLOUD_CONFIG',
        resourceType: 'CloudResource',
        resourceId: resourceName.trim(),
        details: { provider, findings: audit.findings.length },
        ipAddress: req.ip ?? '',
      });

      res.json({ audit, savedFindings });
    } catch (error) {
      res.status(400).json({ error: error instanceof Error ? error.message : 'Cloud posture audit failed.' });
    }
  },
);

// Vulnerabilities CRUD & Workflow
apiRouter.get('/vulnerabilities', requireAuth, async (req: AuthRequest, res) => {
  try {
    const projectId = req.query.projectId ? Number(req.query.projectId) : null;
    const rows = projectId
      ? await db.select().from(vulnerabilities).where(eq(vulnerabilities.projectId, projectId)).orderBy(desc(vulnerabilities.discoveredAt))
      : await db.select().from(vulnerabilities).orderBy(desc(vulnerabilities.discoveredAt));
    res.json({ vulnerabilities: rows });
  } catch (error) {
    console.error('List vulnerabilities error:', error);
    res.status(500).json({ error: 'Failed to load vulnerabilities.' });
  }
});

apiRouter.post(
  '/vulnerabilities',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester']),
  async (req: AuthRequest, res) => {
    try {
      const b = req.body as Partial<NormalizedFinding> & { projectId?: number };
      if (!b.projectId || !b.title?.trim() || !b.affectedAsset?.trim() || !b.description?.trim()) {
        res.status(400).json({ error: 'projectId, title, affectedAsset, and description are required.' });
        return;
      }
      const [inserted] = await db
        .insert(vulnerabilities)
        .values({
          projectId: b.projectId,
          title: b.title.trim(),
          severity: b.severity || 'Medium',
          cvssScore: b.cvssScore || '5.0',
          cveId: b.cveId || '',
          cweId: b.cweId || '',
          owaspCategory: b.owaspCategory || '',
          affectedAsset: b.affectedAsset.trim(),
          module: b.module || 'Bug Bounty',
          sourceTool: b.sourceTool || 'Manual Research',
          status: 'Confirmed',
          description: b.description.trim(),
          technicalDetails: b.technicalDetails || '',
          evidence: b.evidence || '',
          reproductionSteps: b.reproductionSteps || '',
          remediation: b.remediation || '',
          references: Array.isArray(b.references) ? b.references : [],
        })
        .returning();

      await recordAuditLog({
        userId: req.dbUser!.id,
        userEmail: req.dbUser!.email,
        action: 'CREATE_VULNERABILITY',
        resourceType: 'Vulnerability',
        resourceId: inserted.id,
        details: { title: inserted.title, severity: inserted.severity },
        ipAddress: req.ip ?? '',
      });

      res.status(201).json({ vulnerability: inserted });
    } catch (error) {
      console.error('Create vulnerability error:', error);
      res.status(500).json({ error: 'Failed to log vulnerability.' });
    }
  },
);

apiRouter.patch(
  '/vulnerabilities/:id',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester', 'Developer']),
  async (req: AuthRequest, res) => {
    try {
      const id = parsePositiveId(req.params.id);
      if (!id) {
        res.status(400).json({ error: 'Invalid vulnerability ID.' });
        return;
      }

      const { status, assignedTo, riskAcceptanceReason, remediation, severity } = req.body as {
        status?: string;
        assignedTo?: string;
        riskAcceptanceReason?: string;
        remediation?: string;
        severity?: string;
      };

      const validStatuses = ['New', 'Confirmed', 'False Positive', 'In Progress', 'Remediated', 'Accepted Risk'];
      const updates: Record<string, unknown> = { updatedAt: new Date() };
      if (status) {
        if (!validStatuses.includes(status)) {
          res.status(400).json({ error: 'Invalid vulnerability status.' });
          return;
        }
        updates.status = status;
        if (status === 'Remediated') {
          updates.resolvedAt = new Date();
        } else {
          updates.resolvedAt = null;
        }
      }
      if (typeof assignedTo === 'string') updates.assignedTo = assignedTo.trim();
      if (typeof riskAcceptanceReason === 'string') updates.riskAcceptanceReason = riskAcceptanceReason.trim();
      if (typeof remediation === 'string') updates.remediation = remediation.trim();
      if (severity && ['Critical', 'High', 'Medium', 'Low', 'Informational'].includes(severity)) {
        updates.severity = severity;
      }

      const updated = await db
        .update(vulnerabilities)
        .set(updates)
        .where(eq(vulnerabilities.id, id))
        .returning();

      if (updated.length === 0) {
        res.status(404).json({ error: 'Vulnerability not found.' });
        return;
      }

      await recordAuditLog({
        userId: req.dbUser!.id,
        userEmail: req.dbUser!.email,
        action: 'UPDATE_VULNERABILITY',
        resourceType: 'Vulnerability',
        resourceId: id,
        details: updates,
        ipAddress: req.ip ?? '',
      });

      res.json({ vulnerability: updated[0] });
    } catch (error) {
      console.error('Update vulnerability error:', error);
      res.status(500).json({ error: 'Failed to update vulnerability.' });
    }
  },
);

apiRouter.delete(
  '/vulnerabilities/:id',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst']),
  async (req: AuthRequest, res) => {
    const id = parsePositiveId(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid vulnerability ID.' });
      return;
    }
    await db.delete(vulnerabilities).where(eq(vulnerabilities.id, id));
    res.json({ ok: true });
  },
);

// AI Intelligence Engine Routes
apiRouter.post('/ai/analyze-vulnerability/:id', requireAuth, async (req: AuthRequest, res) => {
  if (!checkRateLimit(`ai:${req.dbUser!.id}`, 20)) {
    res.status(429).json({ error: 'AI analysis rate limit exceeded. Wait briefly before retrying.' });
    return;
  }

  try {
    const id = parsePositiveId(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid vulnerability ID.' });
      return;
    }

    const rows = await db.select().from(vulnerabilities).where(eq(vulnerabilities.id, id)).limit(1);
    if (rows.length === 0) {
      res.status(404).json({ error: 'Vulnerability not found.' });
      return;
    }

    const vuln = rows[0];
    const lang = (req.body as { language?: string })?.language === 'ar' ? 'ar' : 'en';
    const analysis = await analyzeVulnerabilityWithAi(vuln, lang);

    const [updated] = await db
      .update(vulnerabilities)
      .set({
        aiAnalysis: analysis as unknown as Record<string, unknown>,
        updatedAt: new Date(),
      })
      .where(eq(vulnerabilities.id, id))
      .returning();

    await recordAuditLog({
      userId: req.dbUser!.id,
      userEmail: req.dbUser!.email,
      action: 'AI_ANALYZE_VULNERABILITY',
      resourceType: 'Vulnerability',
      resourceId: id,
      details: { falsePositiveLikelihood: analysis.falsePositiveLikelihood, priorityScore: analysis.priorityScore },
      ipAddress: req.ip ?? '',
    });

    res.json({ vulnerability: updated, analysis });
  } catch (error) {
    console.error('AI analyze vulnerability error:', error);
    const status = error instanceof AiUpstreamError ? error.statusCode : 500;
    res.status(status).json({ error: error instanceof Error ? error.message : 'AI analysis failed.' });
  }
});

apiRouter.post('/ai/correlate', requireAuth, async (req: AuthRequest, res) => {
  if (!checkRateLimit(`ai:${req.dbUser!.id}`, 20)) {
    res.status(429).json({ error: 'AI rate limit exceeded.' });
    return;
  }

  try {
    const { projectId, language } = req.body as { projectId?: number; language?: string };
    if (!projectId) {
      res.status(400).json({ error: 'projectId is required.' });
      return;
    }

    const projRows = await db.select().from(projects).where(eq(projects.id, projectId)).limit(1);
    if (projRows.length === 0) {
      res.status(404).json({ error: 'Project not found.' });
      return;
    }

    const projectVulns = await db
      .select()
      .from(vulnerabilities)
      .where(eq(vulnerabilities.projectId, projectId))
      .orderBy(desc(vulnerabilities.discoveredAt));

    if (projectVulns.length === 0) {
      res.status(400).json({ error: 'No vulnerabilities recorded for this project to correlate.' });
      return;
    }

    const correlation = await correlateProjectFindingsWithAi(
      projRows[0].name,
      projectVulns,
      language === 'ar' ? 'ar' : 'en',
    );
    res.json({ correlation });
  } catch (error) {
    console.error('AI correlate error:', error);
    const status = error instanceof AiUpstreamError ? error.statusCode : 500;
    res.status(status).json({ error: error instanceof Error ? error.message : 'AI correlation failed.' });
  }
});

apiRouter.post('/ai/chat', requireAuth, async (req: AuthRequest, res) => {
  if (!checkRateLimit(`ai:${req.dbUser!.id}`, 30)) {
    res.status(429).json({ error: 'AI assistant rate limit exceeded.' });
    return;
  }

  try {
    const { projectId, question, history, language } = req.body as {
      projectId?: number | null;
      question?: string;
      history?: Array<{ role: 'user' | 'assistant'; content: string }>;
      language?: string;
    };

    if (!question?.trim()) {
      res.status(400).json({ error: 'Question cannot be empty.' });
      return;
    }

    let projectContext: {
      name: string;
      organization: string;
      authorizedDomains: string[];
      assetsCount: number;
    } | null = null;
    let projectVulns: Array<{
      id: number;
      title: string;
      severity: string;
      cvssScore: string;
      cweId: string;
      affectedAsset: string;
      status: string;
      sourceTool: string;
      evidence: string;
    }> = [];

    if (projectId) {
      const pRows = await db.select().from(projects).where(eq(projects.id, projectId)).limit(1);
      if (pRows.length > 0) {
        const assetRows = await db.select({ id: assets.id }).from(assets).where(eq(assets.projectId, projectId));
        projectContext = {
          name: pRows[0].name,
          organization: pRows[0].organization,
          authorizedDomains: pRows[0].authorizedDomains,
          assetsCount: assetRows.length,
        };
        projectVulns = await db
          .select({
            id: vulnerabilities.id,
            title: vulnerabilities.title,
            severity: vulnerabilities.severity,
            cvssScore: vulnerabilities.cvssScore,
            cweId: vulnerabilities.cweId,
            affectedAsset: vulnerabilities.affectedAsset,
            status: vulnerabilities.status,
            sourceTool: vulnerabilities.sourceTool,
            evidence: vulnerabilities.evidence,
          })
          .from(vulnerabilities)
          .where(eq(vulnerabilities.projectId, projectId))
          .orderBy(desc(vulnerabilities.discoveredAt));
      }
    } else {
      projectVulns = await db
        .select({
          id: vulnerabilities.id,
          title: vulnerabilities.title,
          severity: vulnerabilities.severity,
          cvssScore: vulnerabilities.cvssScore,
          cweId: vulnerabilities.cweId,
          affectedAsset: vulnerabilities.affectedAsset,
          status: vulnerabilities.status,
          sourceTool: vulnerabilities.sourceTool,
          evidence: vulnerabilities.evidence,
        })
        .from(vulnerabilities)
        .orderBy(desc(vulnerabilities.discoveredAt))
        .limit(25);
    }

    const answer = await chatWithSecurityAssistant({
      question: question.trim(),
      projectContext,
      vulnerabilities: projectVulns,
      history: Array.isArray(history) ? history : [],
      language: language === 'ar' ? 'ar' : 'en',
    });

    res.json({ answer });
  } catch (error) {
    console.error('AI chat error:', error);
    const status = error instanceof AiUpstreamError ? error.statusCode : 500;
    res.status(status).json({ error: error instanceof Error ? error.message : 'AI assistant error.' });
  }
});

// Reports Generator
apiRouter.get('/reports', requireAuth, async (req: AuthRequest, res) => {
  try {
    const projectId = req.query.projectId ? Number(req.query.projectId) : null;
    const rows = projectId
      ? await db.select().from(reports).where(eq(reports.projectId, projectId)).orderBy(desc(reports.createdAt))
      : await db.select().from(reports).orderBy(desc(reports.createdAt));
    res.json({ reports: rows });
  } catch (error) {
    console.error('List reports error:', error);
    res.status(500).json({ error: 'Failed to load reports.' });
  }
});

apiRouter.post('/reports/generate', requireAuth, async (req: AuthRequest, res) => {
  try {
    const { projectId, title, reportType, includeAiSummary, statuses, language } = req.body as {
      projectId?: number;
      title?: string;
      reportType?: string;
      includeAiSummary?: boolean;
      statuses?: string[];
      language?: string;
    };

    if (!projectId || !title?.trim()) {
      res.status(400).json({ error: 'projectId and report title are required.' });
      return;
    }

    const projRows = await db.select().from(projects).where(eq(projects.id, projectId)).limit(1);
    if (projRows.length === 0) {
      res.status(404).json({ error: 'Project not found.' });
      return;
    }
    const project = projRows[0];

    const vulnRows =
      Array.isArray(statuses) && statuses.length > 0
        ? await db
            .select()
            .from(vulnerabilities)
            .where(and(eq(vulnerabilities.projectId, projectId), inArray(vulnerabilities.status, statuses)))
            .orderBy(desc(vulnerabilities.discoveredAt))
        : await db
            .select()
            .from(vulnerabilities)
            .where(eq(vulnerabilities.projectId, projectId))
            .orderBy(desc(vulnerabilities.discoveredAt));

    let executiveSummary = `Assessment report for ${project.name} (${project.organization}) covering ${vulnRows.length} security finding(s) within authorized scope.`;
    if (includeAiSummary && process.env.GEMINI_API_KEY) {
      try {
        executiveSummary = await generateExecutiveSummaryWithAi(
          project,
          vulnRows,
          language === 'ar' ? 'ar' : 'en',
        );
      } catch (aiErr) {
        console.warn('AI summary generation fell back to factual summary:', aiErr);
      }
    }

    const [created] = await db
      .insert(reports)
      .values({
        projectId,
        createdByUserId: req.dbUser!.id,
        title: title.trim(),
        reportType: reportType || 'Technical',
        executiveSummary,
        vulnerabilityCount: vulnRows.length,
        contentJson: {
          project: {
            name: project.name,
            organization: project.organization,
            authorizedDomains: project.authorizedDomains,
            authorizedIpRanges: project.authorizedIpRanges,
            scopeExpiresAt: project.scopeExpiresAt,
          },
          generatedBy: req.dbUser!.email,
          generatedAt: new Date().toISOString(),
          vulnerabilities: vulnRows,
        },
      })
      .returning();

    await recordAuditLog({
      userId: req.dbUser!.id,
      userEmail: req.dbUser!.email,
      action: 'GENERATE_REPORT',
      resourceType: 'Report',
      resourceId: created.id,
      details: { title: created.title, vulnerabilityCount: vulnRows.length },
      ipAddress: req.ip ?? '',
    });

    res.status(201).json({ report: created });
  } catch (error) {
    console.error('Generate report error:', error);
    res.status(500).json({ error: 'Failed to generate security report.' });
  }
});

apiRouter.delete(
  '/reports/:id',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst']),
  async (req: AuthRequest, res) => {
    const id = parsePositiveId(req.params.id);
    if (!id) {
      res.status(400).json({ error: 'Invalid report ID.' });
      return;
    }
    await db.delete(reports).where(eq(reports.id, id));
    res.json({ ok: true });
  },
);

// Integrations & Tool Output Import
apiRouter.get('/integrations', requireAuth, async (_req: AuthRequest, res) => {
  try {
    const [toolStatuses, savedConfigs] = await Promise.all([
      inspectInstalledTools(),
      db.select().from(integrationConfigs),
    ]);
    res.json({ tools: toolStatuses, configs: savedConfigs });
  } catch (error) {
    console.error('Integrations status error:', error);
    res.status(500).json({ error: 'Failed to inspect tool integrations.' });
  }
});

apiRouter.post(
  '/integrations/config',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst']),
  async (req: AuthRequest, res) => {
    try {
      const { toolKey, displayName, category, endpointUrl, enabled } = req.body as {
        toolKey?: string;
        displayName?: string;
        category?: string;
        endpointUrl?: string;
        enabled?: boolean;
      };
      if (!toolKey || !displayName || !category) {
        res.status(400).json({ error: 'toolKey, displayName, and category are required.' });
        return;
      }

      const [saved] = await db
        .insert(integrationConfigs)
        .values({
          userId: req.dbUser!.id,
          toolKey,
          displayName,
          category,
          endpointUrl: (endpointUrl ?? '').trim(),
          enabled: Boolean(enabled),
          updatedAt: new Date(),
        })
        .onConflictDoUpdate({
          target: integrationConfigs.toolKey,
          set: {
            endpointUrl: (endpointUrl ?? '').trim(),
            enabled: Boolean(enabled),
            updatedAt: new Date(),
          },
        })
        .returning();

      res.json({ config: saved });
    } catch (error) {
      console.error('Save integration config error:', error);
      res.status(500).json({ error: 'Failed to save integration configuration.' });
    }
  },
);

apiRouter.post(
  '/integrations/import',
  requireAuth,
  requireRole(['Administrator', 'Security Analyst', 'Penetration Tester']),
  async (req: AuthRequest, res) => {
    try {
      const { projectId, format, content } = req.body as {
        projectId?: number;
        format?: 'nuclei' | 'zap' | 'burp_xml' | 'nmap_xml' | 'semgrep';
        content?: string;
      };
      if (!projectId || !format || !content?.trim()) {
        res.status(400).json({ error: 'projectId, format, and tool output content are required.' });
        return;
      }

      const parsedFindings = parseExternalToolReport(format, content);
      const savedCount = await insertFindingsWithDedupe(projectId, null, parsedFindings);

      await recordAuditLog({
        userId: req.dbUser!.id,
        userEmail: req.dbUser!.email,
        action: 'IMPORT_TOOL_FINDINGS',
        resourceType: 'Vulnerability',
        resourceId: projectId,
        details: { format, parsedCount: parsedFindings.length, savedCount },
        ipAddress: req.ip ?? '',
      });

      res.json({ parsedCount: parsedFindings.length, savedCount });
    } catch (error) {
      res.status(400).json({ error: error instanceof Error ? error.message : 'Failed to parse tool report.' });
    }
  },
);

// Audit Logs
apiRouter.get('/audit-logs', requireAuth, async (_req: AuthRequest, res) => {
  try {
    const rows = await db.select().from(auditLogs).orderBy(desc(auditLogs.createdAt)).limit(100);
    res.json({ logs: rows });
  } catch (error) {
    console.error('List audit logs error:', error);
    res.status(500).json({ error: 'Failed to load audit logs.' });
  }
});
