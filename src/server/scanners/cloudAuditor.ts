import type { NormalizedFinding } from './webScanner.ts';

export interface CloudAuditResult {
  provider: 'AWS' | 'Azure' | 'GCP';
  resourceName: string;
  checksEvaluated: number;
  findings: NormalizedFinding[];
}

export function auditCloudConfiguration(
  provider: 'AWS' | 'Azure' | 'GCP',
  resourceName: string,
  rawJson: string,
): CloudAuditResult {
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(rawJson) as Record<string, unknown>;
  } catch (err) {
    throw new Error(`Invalid cloud configuration JSON: ${err instanceof Error ? err.message : 'Parse error'}`);
  }

  const findings: NormalizedFinding[] = [];
  let checksEvaluated = 0;

  // 1. IAM Policy Statements (AWS IAM / S3 Bucket Policy)
  const statements = Array.isArray(parsed.Statement)
    ? (parsed.Statement as Array<Record<string, unknown>>)
    : Array.isArray(parsed.bindings)
      ? (parsed.bindings as Array<Record<string, unknown>>)
      : [];

  for (const stmt of statements) {
    checksEvaluated++;
    const effect = String(stmt.Effect ?? 'Allow');
    const action = stmt.Action;
    const resource = stmt.Resource;
    const principal = stmt.Principal;
    const condition = stmt.Condition;

    const actionList = Array.isArray(action) ? action.map(String) : action ? [String(action)] : [];
    const resourceList = Array.isArray(resource) ? resource.map(String) : resource ? [String(resource)] : [];

    if (
      effect === 'Allow' &&
      (actionList.includes('*') || actionList.some((a) => a.endsWith(':*'))) &&
      resourceList.includes('*')
    ) {
      findings.push({
        title: `Overly Permissive ${provider} IAM Policy (Wildcard Action & Resource)`,
        severity: 'Critical',
        cvssScore: '9.0',
        cveId: '',
        cweId: 'CWE-269',
        owaspCategory: 'A01:2021 - Broken Access Control',
        affectedAsset: resourceName,
        module: 'Cloud Security',
        sourceTool: 'CyberMind Cloud Posture Auditor',
        description: 'IAM policy statement grants wildcard administrative actions across all resources ("*").',
        technicalDetails: `Action: ${JSON.stringify(action)}, Resource: ${JSON.stringify(resource)}`,
        evidence: JSON.stringify(stmt, null, 2),
        reproductionSteps: '1. Review IAM policy document statement.',
        remediation: 'Apply principle of least privilege by scoping Action to required operations and Resource to explicit ARNs.',
        references: ['https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html'],
      });
    }

    const isPublicPrincipal =
      principal === '*' ||
      (typeof principal === 'object' && principal !== null && (principal as Record<string, unknown>).AWS === '*');

    if (effect === 'Allow' && isPublicPrincipal && !condition) {
      findings.push({
        title: `Publicly Accessible ${provider} Resource Policy (Principal: "*")`,
        severity: 'Critical',
        cvssScore: '9.3',
        cveId: '',
        cweId: 'CWE-284',
        owaspCategory: 'A01:2021 - Broken Access Control',
        affectedAsset: resourceName,
        module: 'Cloud Security',
        sourceTool: 'CyberMind Cloud Posture Auditor',
        description: 'Resource policy allows unauthenticated public access via Principal: "*" without restricting Condition clauses.',
        technicalDetails: `Principal: ${JSON.stringify(principal)}, Action: ${JSON.stringify(action)}`,
        evidence: JSON.stringify(stmt, null, 2),
        reproductionSteps: '1. Inspect Bucket/Resource policy Principal and Condition blocks.',
        remediation: 'Remove Principal: "*" or restrict access with explicit IAM principals, VPC endpoint, or source account conditions.',
        references: ['https://cwe.mitre.org/data/definitions/284.html'],
      });
    }

    // GCP IAM bindings public check
    const members = Array.isArray(stmt.members) ? stmt.members.map(String) : [];
    if (members.includes('allUsers') || members.includes('allAuthenticatedUsers')) {
      findings.push({
        title: `Public GCP IAM Binding (${members.filter((m) => m.startsWith('all')).join(', ')})`,
        severity: 'Critical',
        cvssScore: '9.1',
        cveId: '',
        cweId: 'CWE-284',
        owaspCategory: 'A01:2021 - Broken Access Control',
        affectedAsset: resourceName,
        module: 'Cloud Security',
        sourceTool: 'CyberMind Cloud Posture Auditor',
        description: `GCP IAM binding grants role "${String(stmt.role ?? '')}" to public internet identities.`,
        technicalDetails: `Role: ${String(stmt.role ?? '')} | Members: ${members.join(', ')}`,
        evidence: JSON.stringify(stmt, null, 2),
        reproductionSteps: '1. Inspect GCP IAM policy bindings.',
        remediation: 'Remove allUsers and allAuthenticatedUsers bindings and grant access to specific service accounts or groups.',
        references: ['https://cloud.google.com/iam/docs/overview'],
      });
    }
  }

  // 2. Security Groups / NSG Ingress Rules
  const ipPermissions = Array.isArray(parsed.IpPermissions)
    ? (parsed.IpPermissions as Array<Record<string, unknown>>)
    : Array.isArray(parsed.securityRules)
      ? (parsed.securityRules as Array<Record<string, unknown>>)
      : [];

  const sensitivePorts = new Set([22, 3389, 5432, 3306, 6379, 27017, 445]);
  for (const rule of ipPermissions) {
    checksEvaluated++;
    const cidrs = Array.isArray(rule.IpRanges)
      ? (rule.IpRanges as Array<{ CidrIp?: string }>).map((r) => r.CidrIp ?? '')
      : rule.sourceAddressPrefix
        ? [String(rule.sourceAddressPrefix)]
        : [];
    const ipv6Cidrs = Array.isArray(rule.Ipv6Ranges)
      ? (rule.Ipv6Ranges as Array<{ CidrIpv6?: string }>).map((r) => r.CidrIpv6 ?? '')
      : [];

    const openToWorld =
      cidrs.includes('0.0.0.0/0') || cidrs.includes('*') || ipv6Cidrs.includes('::/0');
    const fromPort = Number(rule.FromPort ?? rule.destinationPortRange ?? -1);
    const toPort = Number(rule.ToPort ?? rule.destinationPortRange ?? -1);

    if (openToWorld) {
      const exposesAll = fromPort === -1 || (fromPort <= 22 && toPort >= 3389) || rule.IpProtocol === '-1';
      const exposesSensitive =
        exposesAll || Array.from(sensitivePorts).some((p) => p >= fromPort && p <= toPort);

      if (exposesSensitive) {
        findings.push({
          title: `Unrestricted Public Ingress (0.0.0.0/0) on Sensitive Port(s) ${fromPort === -1 ? 'ALL' : `${fromPort}-${toPort}`}`,
          severity: 'High',
          cvssScore: '8.2',
          cveId: '',
          cweId: 'CWE-284',
          owaspCategory: 'A05:2021 - Security Misconfiguration',
          affectedAsset: resourceName,
          module: 'Cloud Security',
          sourceTool: 'CyberMind Cloud Posture Auditor',
          description: 'Network security rule exposes management or database ports to the entire public internet.',
          technicalDetails: `Rule exposes ports ${fromPort === -1 ? 'ALL' : `${fromPort}-${toPort}`} to 0.0.0.0/0.`,
          evidence: JSON.stringify(rule, null, 2),
          reproductionSteps: '1. Inspect Security Group / NSG ingress rules.',
          remediation: 'Restrict ingress CIDR blocks to corporate VPN, Bastion host, or internal VPC ranges.',
          references: ['https://cwe.mitre.org/data/definitions/284.html'],
        });
      }
    }
  }

  // 3. Encryption & Logging Posture Flags
  if (parsed.encryption === false || parsed.ServerSideEncryptionConfiguration === null || parsed.storageEncrypted === false) {
    checksEvaluated++;
    findings.push({
      title: 'Cloud Storage / Volume Encryption Disabled',
      severity: 'High',
      cvssScore: '7.4',
      cveId: '',
      cweId: 'CWE-311',
      owaspCategory: 'A02:2021 - Cryptographic Failures',
      affectedAsset: resourceName,
      module: 'Cloud Security',
      sourceTool: 'CyberMind Cloud Posture Auditor',
      description: 'Configuration indicates encryption at rest is disabled.',
      technicalDetails: 'Storage encryption flag set to false/null.',
      evidence: JSON.stringify({ encryption: parsed.encryption, storageEncrypted: parsed.storageEncrypted }),
      reproductionSteps: '1. Review encryption configuration in cloud resource definition.',
      remediation: 'Enable default AES-256 or KMS Customer-Managed Key encryption at rest.',
      references: ['https://cwe.mitre.org/data/definitions/311.html'],
    });
  }

  if (parsed.loggingEnabled === false || parsed.cloudTrailEnabled === false) {
    checksEvaluated++;
    findings.push({
      title: 'Cloud Audit Logging & Monitoring Disabled',
      severity: 'Medium',
      cvssScore: '5.3',
      cveId: '',
      cweId: 'CWE-778',
      owaspCategory: 'A09:2021 - Security Logging and Monitoring Failures',
      affectedAsset: resourceName,
      module: 'Cloud Security',
      sourceTool: 'CyberMind Cloud Posture Auditor',
      description: 'Audit logging is explicitly disabled in the evaluated cloud resource configuration.',
      technicalDetails: 'loggingEnabled=false or cloudTrailEnabled=false',
      evidence: JSON.stringify({ loggingEnabled: parsed.loggingEnabled, cloudTrailEnabled: parsed.cloudTrailEnabled }),
      reproductionSteps: '1. Inspect logging configuration flags.',
      remediation: 'Enable immutable multi-region CloudTrail / Cloud Audit Logs with centralized log retention.',
      references: ['https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/'],
    });
  }

  return {
    provider,
    resourceName,
    checksEvaluated: Math.max(checksEvaluated, 1),
    findings,
  };
}
