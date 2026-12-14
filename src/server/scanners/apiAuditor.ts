import * as yaml from 'js-yaml';
import type { NormalizedFinding } from './webScanner.ts';

export interface ParsedApiEndpoint {
  method: string;
  path: string;
  summary: string;
  authenticated: boolean;
  authSchemes: string[];
  parameters: Array<{ name: string; location: string; required: boolean }>;
  riskTags: string[];
}

export interface ApiAuditResult {
  specType: 'OpenAPI' | 'GraphQL';
  title: string;
  version: string;
  baseUrl: string;
  endpoints: ParsedApiEndpoint[];
  findings: NormalizedFinding[];
}

const SENSITIVE_FIELD_RE = /(password|passwd|secret|token|apikey|api_key|private_key|ssn|credit_card|salt|hash)/i;
const ADMIN_PATH_RE = /(\/admin|\/internal|\/debug|\/actuator|\/metrics|\/role|\/permissions)/i;

export function auditApiSpecification(rawSpec: string, specName: string): ApiAuditResult {
  const trimmed = rawSpec.trim();
  if (!trimmed) {
    throw new Error('API specification content is empty.');
  }

  // Detect GraphQL SDL vs OpenAPI JSON/YAML
  if (!trimmed.startsWith('{') && /\b(type\s+Query|type\s+Mutation|schema\s*\{)/i.test(trimmed)) {
    return auditGraphQLSchema(trimmed, specName);
  }

  let doc: Record<string, unknown>;
  try {
    doc = (trimmed.startsWith('{') ? JSON.parse(trimmed) : yaml.load(trimmed)) as Record<string, unknown>;
  } catch (err) {
    throw new Error(`Failed to parse OpenAPI/JSON/YAML specification: ${err instanceof Error ? err.message : 'Invalid syntax'}`);
  }

  if (!doc || typeof doc !== 'object') {
    throw new Error('Parsed specification is not a valid object.');
  }

  // Check if GraphQL introspection JSON
  if ((doc as { data?: { __schema?: unknown } }).data?.__schema || (doc as { __schema?: unknown }).__schema) {
    return auditGraphQLIntrospection(doc, specName);
  }

  const info = (doc.info as Record<string, unknown>) ?? {};
  const title = typeof info.title === 'string' ? info.title : specName;
  const version = typeof info.version === 'string' ? info.version : '1.0.0';

  const servers = Array.isArray(doc.servers) ? (doc.servers as Array<{ url?: string }>) : [];
  let baseUrl = servers[0]?.url ?? '';
  if (!baseUrl && typeof doc.host === 'string') {
    const schemes = Array.isArray(doc.schemes) ? (doc.schemes as string[]) : ['https'];
    baseUrl = `${schemes[0] || 'https'}://${doc.host}${typeof doc.basePath === 'string' ? doc.basePath : ''}`;
  }

  const globalSecurity = Array.isArray(doc.security) ? doc.security : [];
  const findings: NormalizedFinding[] = [];
  const endpoints: ParsedApiEndpoint[] = [];

  if (baseUrl.toLowerCase().startsWith('http://')) {
    findings.push({
      title: `API Server Configured Over Cleartext HTTP (${baseUrl})`,
      severity: 'High',
      cvssScore: '7.4',
      cveId: '',
      cweId: 'CWE-319',
      owaspCategory: 'API8:2023 - Security Misconfiguration',
      affectedAsset: baseUrl,
      module: 'API Security',
      sourceTool: 'CyberMind API Auditor',
      description: 'The API specification defines a non-TLS http:// server endpoint.',
      technicalDetails: `Server URL: ${baseUrl}`,
      evidence: `servers[0].url = "${baseUrl}"`,
      reproductionSteps: '1. Inspect OpenAPI servers/schemes configuration.',
      remediation: 'Use https:// exclusively and enforce TLS 1.2+ across all API gateways.',
      references: ['https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/'],
    });
  }

  // Check securitySchemes for query-string API keys or HTTP Basic without TLS
  const components = (doc.components as Record<string, unknown>) ?? {};
  const securitySchemes =
    (components.securitySchemes as Record<string, Record<string, unknown>>) ??
    (doc.securityDefinitions as Record<string, Record<string, unknown>>) ??
    {};

  for (const [schemeName, schemeDef] of Object.entries(securitySchemes)) {
    if (schemeDef?.type === 'apiKey' && schemeDef?.in === 'query') {
      findings.push({
        title: `API Key Transmitted in URL Query String (${schemeName})`,
        severity: 'Medium',
        cvssScore: '5.5',
        cveId: '',
        cweId: 'CWE-598',
        owaspCategory: 'API2:2023 - Broken Authentication',
        affectedAsset: `${title} (${schemeName})`,
        module: 'API Security',
        sourceTool: 'CyberMind API Auditor',
        description: 'API key credentials passed in query parameters are logged in proxies, browser histories, and server access logs.',
        technicalDetails: `Security scheme "${schemeName}" has type="apiKey" and in="query".`,
        evidence: JSON.stringify(schemeDef, null, 2),
        reproductionSteps: '1. Review components.securitySchemes in OpenAPI spec.',
        remediation: 'Transmit API keys and tokens only in HTTP Authorization headers, never in URL query strings.',
        references: ['https://cwe.mitre.org/data/definitions/598.html'],
      });
    }
  }

  const paths = (doc.paths as Record<string, Record<string, unknown>>) ?? {};
  const httpMethods = ['get', 'post', 'put', 'patch', 'delete', 'options', 'head'];

  for (const [pathStr, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== 'object') continue;
    const pathParams = Array.isArray(pathItem.parameters) ? (pathItem.parameters as Array<Record<string, unknown>>) : [];

    for (const method of httpMethods) {
      const op = pathItem[method] as Record<string, unknown> | undefined;
      if (!op || typeof op !== 'object') continue;

      const opSecurity = Array.isArray(op.security) ? op.security : globalSecurity;
      const isPublicOverride = Array.isArray(op.security) && op.security.length === 0;
      const authenticated = !isPublicOverride && opSecurity.length > 0;
      const authSchemes = opSecurity.flatMap((s) => (s && typeof s === 'object' ? Object.keys(s) : []));

      const combinedParams = [
        ...pathParams,
        ...(Array.isArray(op.parameters) ? (op.parameters as Array<Record<string, unknown>>) : []),
      ].map((p) => ({
        name: String(p.name ?? 'param'),
        location: String(p.in ?? 'query'),
        required: Boolean(p.required),
      }));

      const riskTags: string[] = [];
      const upperMethod = method.toUpperCase();
      const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(upperMethod);
      const isAuthRoute = /\/(login|auth|token|signin|register|health|status|public)/i.test(pathStr);

      // Broken Auth / BFLA
      if (!authenticated && !isAuthRoute && (isMutating || ADMIN_PATH_RE.test(pathStr))) {
        riskTags.push('Unauthenticated Sensitive/Mutating Endpoint');
        findings.push({
          title: `Unauthenticated ${upperMethod} Endpoint: ${pathStr}`,
          severity: ADMIN_PATH_RE.test(pathStr) ? 'Critical' : 'High',
          cvssScore: ADMIN_PATH_RE.test(pathStr) ? '9.1' : '7.5',
          cveId: '',
          cweId: 'CWE-306',
          owaspCategory: ADMIN_PATH_RE.test(pathStr)
            ? 'API5:2023 - Broken Function Level Authorization'
            : 'API2:2023 - Broken Authentication',
          affectedAsset: `${upperMethod} ${pathStr}`,
          module: 'API Security',
          sourceTool: 'CyberMind API Auditor',
          description: `Endpoint ${upperMethod} ${pathStr} has no security scheme assigned in the OpenAPI specification.`,
          technicalDetails: `Operation security array is empty or unset on a ${isMutating ? 'state-changing' : 'privileged'} route.`,
          evidence: `${upperMethod} ${pathStr} -> security: ${JSON.stringify(opSecurity)}`,
          reproductionSteps: `1. Inspect operation ${upperMethod} ${pathStr} in ${specName}.\n2. Verify authentication enforcement on gateway and handler.`,
          remediation: 'Apply explicit authentication and role-based authorization scopes to the endpoint.',
          references: ['https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/'],
        });
      }

      // BOLA indicator on object ID paths
      if (/\{[^}]*(id|uuid|account|user|order|key)[^}]*\}/i.test(pathStr)) {
        riskTags.push('Object-Level Auth Review (BOLA)');
        if (!authenticated) {
          findings.push({
            title: `Potential Broken Object Level Authorization (BOLA) on ${upperMethod} ${pathStr}`,
            severity: 'High',
            cvssScore: '8.2',
            cveId: '',
            cweId: 'CWE-639',
            owaspCategory: 'API1:2023 - Broken Object Level Authorization',
            affectedAsset: `${upperMethod} ${pathStr}`,
            module: 'API Security',
            sourceTool: 'CyberMind API Auditor',
            description: 'Endpoint accepts an object identifier in the path without documented security requirements.',
            technicalDetails: `Path "${pathStr}" uses resource ID parameters without declared authentication/ownership checks.`,
            evidence: `${upperMethod} ${pathStr} | Parameters: ${combinedParams.map((p) => p.name).join(', ')}`,
            reproductionSteps: `1. Test accessing ${pathStr} with a secondary test account or unauthenticated request.`,
            remediation: 'Enforce strict object-ownership checks on the server comparing the authenticated user ID against the resource owner.',
            references: ['https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/'],
          });
        }
      }

      // Excessive Data Exposure check in responses JSON
      const responsesStr = JSON.stringify(op.responses ?? {});
      const sensitiveMatch = responsesStr.match(SENSITIVE_FIELD_RE);
      if (sensitiveMatch && !isAuthRoute) {
        riskTags.push(`Sensitive Field in Schema (${sensitiveMatch[1]})`);
        findings.push({
          title: `Potential Excessive Data Exposure (${sensitiveMatch[1]}) in ${upperMethod} ${pathStr}`,
          severity: 'Medium',
          cvssScore: '5.9',
          cveId: '',
          cweId: 'CWE-213',
          owaspCategory: 'API3:2023 - Broken Object Property Level Authorization',
          affectedAsset: `${upperMethod} ${pathStr}`,
          module: 'API Security',
          sourceTool: 'CyberMind API Auditor',
          description: `Response schema references potentially sensitive property "${sensitiveMatch[1]}".`,
          technicalDetails: `Matched field "${sensitiveMatch[1]}" in response schema of ${upperMethod} ${pathStr}.`,
          evidence: `Field pattern matched: ${sensitiveMatch[1]}`,
          reproductionSteps: `1. Inspect response DTO schema for ${upperMethod} ${pathStr}.`,
          remediation: 'Use explicit response DTOs / allowlists to strip internal secrets, hashes, and sensitive attributes before serialization.',
          references: ['https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/'],
        });
      }

      // Unrestricted Resource Consumption (GET collection without pagination)
      if (
        upperMethod === 'GET' &&
        !pathStr.includes('{') &&
        !combinedParams.some((p) => /^(limit|page|per_page|cursor|offset|size)$/i.test(p.name))
      ) {
        riskTags.push('No Pagination Params');
      }

      endpoints.push({
        method: upperMethod,
        path: pathStr,
        summary: typeof op.summary === 'string' ? op.summary : typeof op.description === 'string' ? op.description.slice(0, 80) : '',
        authenticated,
        authSchemes,
        parameters: combinedParams,
        riskTags,
      });
    }
  }

  return {
    specType: 'OpenAPI',
    title,
    version,
    baseUrl,
    endpoints,
    findings,
  };
}

function auditGraphQLSchema(sdl: string, specName: string): ApiAuditResult {
  const endpoints: ParsedApiEndpoint[] = [];
  const findings: NormalizedFinding[] = [];

  const queryMatch = sdl.match(/type\s+Query\s*\{([\s\S]*?)\}/);
  const mutationMatch = sdl.match(/type\s+Mutation\s*\{([\s\S]*?)\}/);

  const extractFields = (block: string | undefined, method: 'QUERY' | 'MUTATION') => {
    if (!block) return;
    for (const rawLine of block.split('\n')) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const m = line.match(/^([a-zA-Z0-9_]+)\s*(\(([^)]*)\))?\s*:\s*([^\s!#]+!?)/);
      if (m) {
        const fieldName = m[1];
        const hasAuthDirective = /@(auth|authenticated|hasRole|requireAuth)/i.test(line);
        const riskTags: string[] = [];
        if (method === 'MUTATION' && !hasAuthDirective) {
          riskTags.push('Review Auth Directive');
        }
        endpoints.push({
          method,
          path: fieldName,
          summary: `Returns ${m[4]}`,
          authenticated: hasAuthDirective,
          authSchemes: hasAuthDirective ? ['GraphQL Directive'] : [],
          parameters: m[3]
            ? m[3].split(',').map((p) => ({ name: p.trim().split(':')[0]?.trim() || 'arg', location: 'graphql-arg', required: p.includes('!') }))
            : [],
          riskTags,
        });
      }
    }
  };

  extractFields(queryMatch?.[1], 'QUERY');
  extractFields(mutationMatch?.[1], 'MUTATION');

  const sensitiveMatch = sdl.match(SENSITIVE_FIELD_RE);
  if (sensitiveMatch) {
    findings.push({
      title: `Sensitive Field Exposed in GraphQL Schema (${sensitiveMatch[1]})`,
      severity: 'Medium',
      cvssScore: '5.9',
      cveId: '',
      cweId: 'CWE-200',
      owaspCategory: 'API3:2023 - Broken Object Property Level Authorization',
      affectedAsset: specName,
      module: 'API Security',
      sourceTool: 'CyberMind GraphQL Auditor',
      description: `GraphQL SDL defines field matching "${sensitiveMatch[1]}".`,
      technicalDetails: `Verify field-level resolver authorization and consider disabling production introspection.`,
      evidence: `Matched token: ${sensitiveMatch[1]}`,
      reproductionSteps: '1. Inspect GraphQL schema types for sensitive fields.',
      remediation: 'Remove sensitive fields from public GraphQL types and enforce query depth/complexity limits.',
      references: ['https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html'],
    });
  }

  return {
    specType: 'GraphQL',
    title: specName,
    version: 'GraphQL SDL',
    baseUrl: '',
    endpoints,
    findings,
  };
}

function auditGraphQLIntrospection(doc: Record<string, unknown>, specName: string): ApiAuditResult {
  const schema = ((doc.data as Record<string, unknown>)?.__schema ?? doc.__schema) as {
    types?: Array<{ name: string; fields?: Array<{ name: string }> }>;
  };
  const endpoints: ParsedApiEndpoint[] = [];
  const findings: NormalizedFinding[] = [
    {
      title: 'GraphQL Introspection Schema Available',
      severity: 'Low',
      cvssScore: '3.7',
      cveId: '',
      cweId: 'CWE-200',
      owaspCategory: 'API8:2023 - Security Misconfiguration',
      affectedAsset: specName,
      module: 'API Security',
      sourceTool: 'CyberMind GraphQL Auditor',
      description: 'Full GraphQL introspection JSON was obtained/imported, exposing the complete API schema.',
      technicalDetails: `Types discovered: ${schema.types?.length ?? 0}`,
      evidence: `Introspection __schema contains ${schema.types?.length ?? 0} types.`,
      reproductionSteps: '1. Send __schema introspection query to GraphQL endpoint.',
      remediation: 'Disable GraphQL introspection in production environments.',
      references: ['https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html'],
    },
  ];

  for (const t of schema.types ?? []) {
    if (t.name === 'Query' || t.name === 'Mutation') {
      for (const f of t.fields ?? []) {
        endpoints.push({
          method: t.name.toUpperCase(),
          path: f.name,
          summary: `${t.name} operation`,
          authenticated: false,
          authSchemes: [],
          parameters: [],
          riskTags: ['Introspected'],
        });
      }
    }
  }

  return {
    specType: 'GraphQL',
    title: specName,
    version: 'Introspection',
    baseUrl: '',
    endpoints,
    findings,
  };
}
