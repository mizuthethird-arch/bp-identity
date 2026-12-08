import { Router, type NextFunction, type Request, type Response } from 'express';
import { cookieSpec, type CookieConfig } from '../auth/cookies.js';
import {
  replacePermissionsSchema,
  REPLACE_PERMISSIONS_VALIDATION_MESSAGE,
  staffIdSchema,
  staffPinSchema,
  STAFF_ID_VALIDATION_MESSAGE,
  STAFF_PIN_VALIDATION_MESSAGE,
  toPermissionViewDto,
  toRoleViewDto,
  toStaffViewDto,
  updateStaffSchema,
  UPDATE_STAFF_VALIDATION_MESSAGE,
} from '../auth/dto/staff-admin.dto.js';
import type { RoleAdminService, ReplacePermissionsResult } from '../auth/role-admin.service.js';
import type { SessionService } from '../auth/session.service.js';
import type { AdminLimits } from '../middleware/admin-limits.js';
import type { StaffAdminService, UpdateStaffResult } from '../auth/staff-admin.service.js';
import { verifyStaffAccessToken } from '../auth/staff-token.js';
import { csrfProtection } from '../middleware/csrf.js';
import { requestContext } from '../middleware/request-context.js';
import {
  FORBIDDEN_BODY,
  requireStaff,
  type StaffAuthDeps,
  type StaffPrincipal,
} from '../middleware/require-staff.js';
import { requirePin } from '../middleware/require-pin.js';
import type { StaffSigningConfig } from './staff-auth.js';

export interface StaffAdminRouterDeps {
  cookies: CookieConfig;
  signing: StaffSigningConfig;
  sessions: SessionService;
  permissionsForRole: StaffAuthDeps['permissionsForRole'];
  csrfAllowedOrigins: ReadonlyArray<string>;
  staff: StaffAdminService;
  roles: RoleAdminService;
  adminLimits: AdminLimits;
}

type AuthenticatedRequest = Request & { staff: StaffPrincipal };
type StaffFailure = Exclude<UpdateStaffResult, { ok: true }>['reason'];
type ReplaceFailure = Exclude<ReplacePermissionsResult, { ok: true }>;

const STAFF_NOT_FOUND = { error: { code: 'staff_not_found', message: 'Person not found' } };
const UNKNOWN_ROLE = { error: { code: 'role_not_found', message: 'Unknown role' } };
const LAST_OWNER = {
  error: { code: 'last_owner', message: 'The venue must keep one active owner' },
};
const ROLE_NOT_FOUND = { error: { code: 'role_not_found', message: 'Role not found' } };
const OWNER_LOCKED = {
  error: {
    code: 'owner_locked_permission',
    message: 'The owner role must keep its locked permissions',
  },
};

function sendValidationError(res: Response, message: string): void {
  res.status(400).json({ error: { code: 'validation_error', message } });
}

function sendStaffFailure(res: Response, failure: StaffFailure): void {
  switch (failure) {
    case 'staff_not_found':
      res.status(404).json(STAFF_NOT_FOUND);
      return;
    case 'role_not_found':
      res.status(422).json(UNKNOWN_ROLE);
      return;
    case 'last_owner':
      res.status(409).json(LAST_OWNER);
      return;
    case 'forbidden':
      res.status(403).json(FORBIDDEN_BODY);
      return;
  }
}

function sendReplaceFailure(res: Response, failure: ReplaceFailure): void {
  switch (failure.reason) {
    case 'role_not_found':
      res.status(404).json(ROLE_NOT_FOUND);
      return;
    case 'unknown_permission':
      res.status(422).json({
        error: {
          code: 'unknown_permission',
          message: 'Unknown permission',
          reasons: failure.unknownKeys,
        },
      });
      return;
    case 'owner_locked_permission':
      res.status(422).json(OWNER_LOCKED);
      return;
  }
}

/**
 * Staff and role administration. Every route needs staff.manage and works only on
 * the caller's venue. Changes that end a person's access revoke their sessions in the
 * same transaction.
 */
export function createStaffAdminRouter(deps: StaffAdminRouterDeps): Router {
  const router = Router();
  const csrf = csrfProtection({
    allowedOrigins: deps.csrfAllowedOrigins,
    csrfCookieName: `${deps.cookies.prefix}bp_csrf`,
  });
  const staffAuthDeps: StaffAuthDeps = {
    accessCookieName: cookieSpec('staff_access', deps.cookies).name,
    verifyAccess: async (token) => verifyStaffAccessToken(token, deps.signing),
    isSessionAndStaffActive: (sid, stf) => deps.sessions.isActive(sid, stf),
    permissionsForRole: deps.permissionsForRole,
  };
  const requireStaffManager = requireStaff(staffAuthDeps, 'staff.manage');
  const requireAnyStaff = requireStaff(staffAuthDeps);

  router.get(
    '/api/v1/staff/auth/people',
    requireAnyStaff,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const principal = (req as AuthenticatedRequest).staff;
        const people = await deps.staff.switchable(principal.venueId);
        res.status(200).json({
          people: people.map((person) => ({
            id: person.id,
            display_name: person.displayName,
            role_name: person.roleName,
            is_self: person.id === principal.staffId,
          })),
        });
      } catch (error) {
        next(error);
      }
    },
  );

  router.get(
    '/api/v1/staff',
    requireStaffManager,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const principal = (req as AuthenticatedRequest).staff;
        const staff = await deps.staff.list(principal.venueId);
        res.status(200).json({ staff: staff.map(toStaffViewDto) });
      } catch (error) {
        next(error);
      }
    },
  );

  router.patch(
    '/api/v1/staff/:id',
    csrf,
    requestContext(),
    requireStaffManager,
    deps.adminLimits.edit,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const staffId = staffIdSchema.safeParse(req.params.id);
        if (!staffId.success) {
          sendValidationError(res, STAFF_ID_VALIDATION_MESSAGE);
          return;
        }
        const body = updateStaffSchema.safeParse(req.body);
        if (!body.success) {
          sendValidationError(res, UPDATE_STAFF_VALIDATION_MESSAGE);
          return;
        }

        const principal = (req as AuthenticatedRequest).staff;
        const result = await deps.staff.update({
          venueId: principal.venueId,
          actorStaffId: principal.staffId,
          actorRoleKey: principal.role,
          staffId: staffId.data,
          roleId: body.data.role_id,
          isActive: body.data.is_active,
        });
        if (!result.ok) {
          sendStaffFailure(res, result.reason);
          return;
        }
        res.status(200).json(toStaffViewDto(result.staff));
      } catch (error) {
        next(error);
      }
    },
  );

  router.put(
    '/api/v1/staff/:id/pin',
    csrf,
    requestContext(),
    requireStaffManager,
    deps.adminLimits.pin,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const staffId = staffIdSchema.safeParse(req.params.id);
        if (!staffId.success) {
          sendValidationError(res, STAFF_ID_VALIDATION_MESSAGE);
          return;
        }
        const body = staffPinSchema.safeParse(req.body);
        if (!body.success) {
          sendValidationError(res, STAFF_PIN_VALIDATION_MESSAGE);
          return;
        }

        const principal = (req as AuthenticatedRequest).staff;
        const result = await deps.staff.setPin({
          venueId: principal.venueId,
          actorStaffId: principal.staffId,
          actorRoleKey: principal.role,
          staffId: staffId.data,
          pin: body.data.pin,
        });
        if (!result.ok && result.reason === 'weak_pin') {
          res.status(422).json({
            error: {
              code: 'weak_pin',
              message: 'PIN does not meet the rules',
              reasons: result.problems,
            },
          });
          return;
        }
        if (!result.ok) {
          sendStaffFailure(res, result.reason);
          return;
        }
        res.status(204).end();
      } catch (error) {
        next(error);
      }
    },
  );

  router.delete(
    '/api/v1/staff/:id',
    csrf,
    requestContext(),
    requireStaffManager,
    deps.adminLimits.edit,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const staffId = staffIdSchema.safeParse(req.params.id);
        if (!staffId.success) {
          sendValidationError(res, STAFF_ID_VALIDATION_MESSAGE);
          return;
        }

        const principal = (req as AuthenticatedRequest).staff;
        const result = await deps.staff.remove({
          venueId: principal.venueId,
          actorStaffId: principal.staffId,
          actorRoleKey: principal.role,
          staffId: staffId.data,
        });
        if (!result.ok) {
          sendStaffFailure(res, result.reason);
          return;
        }
        res.status(204).end();
      } catch (error) {
        next(error);
      }
    },
  );

  router.get(
    '/api/v1/roles',
    requireStaffManager,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const principal = (req as AuthenticatedRequest).staff;
        const listing = await deps.roles.list(principal.venueId);
        res.status(200).json({
          roles: listing.roles.map(toRoleViewDto),
          permissions: listing.permissions.map(toPermissionViewDto),
        });
      } catch (error) {
        next(error);
      }
    },
  );

  router.put(
    '/api/v1/roles/:id/permissions',
    csrf,
    requestContext(),
    requireStaffManager,
    requirePin(deps.signing),
    deps.adminLimits.edit,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const roleId = staffIdSchema.safeParse(req.params.id);
        if (!roleId.success) {
          sendValidationError(res, STAFF_ID_VALIDATION_MESSAGE);
          return;
        }
        const body = replacePermissionsSchema.safeParse(req.body);
        if (!body.success) {
          sendValidationError(res, REPLACE_PERMISSIONS_VALIDATION_MESSAGE);
          return;
        }

        const principal = (req as AuthenticatedRequest).staff;
        const result = await deps.roles.replacePermissions({
          venueId: principal.venueId,
          actorStaffId: principal.staffId,
          roleId: roleId.data,
          permissionKeys: body.data.permissions,
        });
        if (!result.ok) {
          sendReplaceFailure(res, result);
          return;
        }
        res.status(200).json(toRoleViewDto(result.role));
      } catch (error) {
        next(error);
      }
    },
  );

  return router;
}
