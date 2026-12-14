import {
  boolean,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name').notNull().default('Security Analyst'),
  role: text('role').notNull().default('Administrator'),
  mfaEnabled: boolean('mfa_enabled').notNull().default(false),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  lastLoginAt: timestamp('last_login_at').defaultNow().notNull(),
});

export const projects = pgTable('projects', {
  id: serial('id').primaryKey(),
  ownerUserId: integer('owner_user_id')
    .references(() => users.id)
    .notNull(),
  name: text('name').notNull(),
  description: text('description').notNull().default(''),
  organization: text('organization').notNull(),
  authorizedDomains: jsonb('authorized_domains').$type<string[]>().notNull().default([]),
  authorizedIpRanges: jsonb('authorized_ip_ranges').$type<string[]>().notNull().default([]),
  approvedMethods: jsonb('approved_methods').$type<string[]>().notNull().default([]),
  authorizationEvidence: text('authorization_evidence').notNull(),
  scopeExpiresAt: timestamp('scope_expires_at').notNull(),
  status: text('status').notNull().default('Active'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const assets = pgTable('assets', {
  id: serial('id').primaryKey(),
  projectId: integer('project_id')
    .references(() => projects.id, { onDelete: 'cascade' })
    .notNull(),
  assetType: text('asset_type').notNull(),
  identifier: text('identifier').notNull(),
  environment: text('environment').notNull().default('Production'),
  criticality: text('criticality').notNull().default('High'),
  technologies: jsonb('technologies').$type<string[]>().notNull().default([]),
  openPorts: jsonb('open_ports')
    .$type<Array<{ port: number; service: string; state: string; banner?: string }>>()
    .notNull()
    .default([]),
  metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
  discoveredBy: text('discovered_by').notNull().default('Manual'),
  lastSeenAt: timestamp('last_seen_at').defaultNow().notNull(),
});

export const scans = pgTable('scans', {
  id: serial('id').primaryKey(),
  projectId: integer('project_id')
    .references(() => projects.id, { onDelete: 'cascade' })
    .notNull(),
  initiatedByUserId: integer('initiated_by_user_id')
    .references(() => users.id)
    .notNull(),
  module: text('module').notNull(),
  toolName: text('tool_name').notNull(),
  target: text('target').notNull(),
  status: text('status').notNull().default('Running'),
  progress: integer('progress').notNull().default(0),
  findingsCount: integer('findings_count').notNull().default(0),
  summary: jsonb('summary').$type<Record<string, unknown>>().notNull().default({}),
  rawOutput: text('raw_output').notNull().default(''),
  startedAt: timestamp('started_at').defaultNow().notNull(),
  completedAt: timestamp('completed_at'),
});

export const vulnerabilities = pgTable('vulnerabilities', {
  id: serial('id').primaryKey(),
  projectId: integer('project_id')
    .references(() => projects.id, { onDelete: 'cascade' })
    .notNull(),
  scanId: integer('scan_id').references(() => scans.id, { onDelete: 'set null' }),
  title: text('title').notNull(),
  severity: text('severity').notNull(),
  cvssScore: text('cvss_score').notNull().default('0.0'),
  cveId: text('cve_id').notNull().default(''),
  cweId: text('cwe_id').notNull().default(''),
  owaspCategory: text('owasp_category').notNull().default(''),
  affectedAsset: text('affected_asset').notNull(),
  module: text('module').notNull(),
  sourceTool: text('source_tool').notNull(),
  status: text('status').notNull().default('New'),
  description: text('description').notNull(),
  technicalDetails: text('technical_details').notNull().default(''),
  evidence: text('evidence').notNull().default(''),
  reproductionSteps: text('reproduction_steps').notNull().default(''),
  remediation: text('remediation').notNull().default(''),
  references: jsonb('references').$type<string[]>().notNull().default([]),
  aiAnalysis: jsonb('ai_analysis').$type<Record<string, unknown> | null>().default(null),
  assignedTo: text('assigned_to').notNull().default(''),
  riskAcceptanceReason: text('risk_acceptance_reason').notNull().default(''),
  discoveredAt: timestamp('discovered_at').defaultNow().notNull(),
  resolvedAt: timestamp('resolved_at'),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const bountyPrograms = pgTable('bounty_programs', {
  id: serial('id').primaryKey(),
  projectId: integer('project_id')
    .references(() => projects.id, { onDelete: 'cascade' })
    .notNull(),
  programName: text('program_name').notNull(),
  platform: text('platform').notNull().default('Private'),
  inScopeAssets: jsonb('in_scope_assets').$type<string[]>().notNull().default([]),
  outOfScopeAssets: jsonb('out_of_scope_assets').$type<string[]>().notNull().default([]),
  bountyRange: text('bounty_range').notNull().default(''),
  notes: text('notes').notNull().default(''),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const apiSpecs = pgTable('api_specs', {
  id: serial('id').primaryKey(),
  projectId: integer('project_id')
    .references(() => projects.id, { onDelete: 'cascade' })
    .notNull(),
  name: text('name').notNull(),
  specType: text('spec_type').notNull(),
  baseUrl: text('base_url').notNull().default(''),
  endpointsCount: integer('endpoints_count').notNull().default(0),
  parsedEndpoints: jsonb('parsed_endpoints')
    .$type<Array<Record<string, unknown>>>()
    .notNull()
    .default([]),
  rawSpec: text('raw_spec').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const artifactAnalyses = pgTable('artifact_analyses', {
  id: serial('id').primaryKey(),
  projectId: integer('project_id')
    .references(() => projects.id, { onDelete: 'cascade' })
    .notNull(),
  module: text('module').notNull(),
  fileName: text('file_name').notNull(),
  fileSize: integer('file_size').notNull(),
  fileFormat: text('file_format').notNull(),
  sha256: text('sha256').notNull(),
  sha1: text('sha1').notNull(),
  md5: text('md5').notNull(),
  extractedMetadata: jsonb('extracted_metadata').$type<Record<string, unknown>>().notNull().default({}),
  iocs: jsonb('iocs').$type<Record<string, unknown>>().notNull().default({}),
  findingsSummary: text('findings_summary').notNull().default(''),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const reports = pgTable('reports', {
  id: serial('id').primaryKey(),
  projectId: integer('project_id')
    .references(() => projects.id, { onDelete: 'cascade' })
    .notNull(),
  createdByUserId: integer('created_by_user_id')
    .references(() => users.id)
    .notNull(),
  title: text('title').notNull(),
  reportType: text('report_type').notNull().default('Technical'),
  executiveSummary: text('executive_summary').notNull().default(''),
  vulnerabilityCount: integer('vulnerability_count').notNull().default(0),
  contentJson: jsonb('content_json').$type<Record<string, unknown>>().notNull().default({}),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const integrationConfigs = pgTable('integration_configs', {
  id: serial('id').primaryKey(),
  userId: integer('user_id')
    .references(() => users.id)
    .notNull(),
  toolKey: text('tool_key').notNull().unique(),
  displayName: text('display_name').notNull(),
  category: text('category').notNull(),
  endpointUrl: text('endpoint_url').notNull().default(''),
  enabled: boolean('enabled').notNull().default(false),
  configJson: jsonb('config_json').$type<Record<string, unknown>>().notNull().default({}),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const auditLogs = pgTable('audit_logs', {
  id: serial('id').primaryKey(),
  userId: integer('user_id').references(() => users.id),
  userEmail: text('user_email').notNull().default(''),
  action: text('action').notNull(),
  resourceType: text('resource_type').notNull(),
  resourceId: text('resource_id').notNull().default(''),
  details: jsonb('details').$type<Record<string, unknown>>().notNull().default({}),
  ipAddress: text('ip_address').notNull().default(''),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});
