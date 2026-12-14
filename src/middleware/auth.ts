import type { Request, Response, NextFunction } from 'express';
import type { DecodedIdToken } from 'firebase-admin/auth';
import { eq } from 'drizzle-orm';
import { adminAuth } from '../lib/firebase-admin.ts';
import { db } from '../db/index.ts';
import { users } from '../db/schema.ts';

export type UserRole =
  | 'Administrator'
  | 'Security Analyst'
  | 'Penetration Tester'
  | 'Developer'
  | 'Read-Only Auditor';

export interface DbUserRecord {
  id: number;
  uid: string;
  email: string;
  displayName: string;
  role: string;
  mfaEnabled: boolean;
}

export interface AuthRequest extends Request {
  user?: DecodedIdToken;
  dbUser?: DbUserRecord;
}

export async function syncFirebaseUser(decoded: DecodedIdToken): Promise<DbUserRecord> {
  const uid = decoded.uid;
  const email = decoded.email ?? 'analyst@cybermind.local';
  const displayName =
    typeof decoded.name === 'string' && decoded.name.trim().length > 0
      ? decoded.name.trim()
      : email.split('@')[0] || 'Security Analyst';

  try {
    const existing = await db.select().from(users).where(eq(users.uid, uid)).limit(1);
    if (existing.length > 0) {
      const updated = await db
        .update(users)
        .set({ email, lastLoginAt: new Date() })
        .where(eq(users.uid, uid))
        .returning();
      return updated[0];
    }

    const allUsers = await db.select({ id: users.id }).from(users).limit(1);
    const defaultRole: UserRole = allUsers.length === 0 ? 'Administrator' : 'Security Analyst';

    const inserted = await db
      .insert(users)
      .values({
        uid,
        email,
        displayName,
        role: defaultRole,
        mfaEnabled: false,
      })
      .onConflictDoUpdate({
        target: users.uid,
        set: { email, lastLoginAt: new Date() },
      })
      .returning();

    return inserted[0];
  } catch (error) {
    console.error('Database user sync failed:', error);
    throw new Error('Authentication profile sync failed.', { cause: error });
  }
}

export const requireAuth = async (
  req: AuthRequest,
  res: Response,
  next: NextFunction,
): Promise<void> => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Unauthorized: Missing bearer token' });
    return;
  }

  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    res.status(401).json({ error: 'Unauthorized: Empty bearer token' });
    return;
  }

  try {
    const decoded = await adminAuth.verifyIdToken(token);
    req.user = decoded;
    req.dbUser = await syncFirebaseUser(decoded);
    next();
  } catch (error) {
    console.error('Auth verification error:', error);
    res.status(401).json({ error: 'Unauthorized: Invalid or expired session token' });
  }
};

export function requireRole(allowedRoles: UserRole[]) {
  return (req: AuthRequest, res: Response, next: NextFunction): void => {
    const role = req.dbUser?.role as UserRole | undefined;
    if (!role || !allowedRoles.includes(role)) {
      res.status(403).json({
        error: `Forbidden: This action requires one of [${allowedRoles.join(', ')}]. Current role: ${role ?? 'Unknown'}.`,
      });
      return;
    }
    next();
  };
}
