import { createOutbox } from '@barpraza/service-kit';
import type { PoolConnection } from 'mysql2/promise';
import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';
import { hashDeviceToken } from './device-token.service.js';
import {
  findActiveDeviceById,
  findPairedDeviceId,
  listDevicesOfVenue,
  lockActiveDeviceOfVenue,
  revokeDevice,
  touchDevice,
  type DeviceListRecord,
  type DeviceRecord,
} from './repositories/device.repository.js';
import {
  revokeRefreshTokensOfDevice,
  revokeSessionsByDevice,
} from './repositories/session.repository.js';

export interface DeviceAdminServiceDeps {
  pool: DbPool;
  audit: AuditLogger;
  now?: () => Date;
}

export interface RevokeDeviceInput {
  venueId: string;
  actorStaffId: string;
  deviceId: string;
}

export interface DeviceAdminService {
  list(venueId: string): Promise<DeviceListRecord[]>;
  /** Returns false when no live device of the venue has that id. */
  revoke(input: RevokeDeviceInput): Promise<boolean>;
  /** The live paired device the token belongs to, marked as seen, or null. */
  heartbeat(token: string): Promise<DeviceRecord | null>;
}

const REVOKED_HISTORY_MS = 30 * 24 * 60 * 60 * 1000;
const LIST_LIMIT = 200;

/** Devices of one venue: list them, disconnect one, and keep paired devices alive. */
export function createDeviceAdminService(deps: DeviceAdminServiceDeps): DeviceAdminService {
  const { pool, audit } = deps;
  const now = deps.now ?? ((): Date => new Date());

  async function applyRevoke(
    conn: PoolConnection,
    input: RevokeDeviceInput,
    at: Date,
  ): Promise<boolean> {
    const found = await lockActiveDeviceOfVenue(conn, input.venueId, input.deviceId);
    if (!found) return false;

    await revokeDevice(conn, input.deviceId, at);
    await revokeSessionsByDevice(conn, input.deviceId, at);
    await revokeRefreshTokensOfDevice(conn, input.deviceId, at);
    await createOutbox({ producer: 'identity', venueId: input.venueId }).enqueue(
      conn,
      'device.revoked',
      {
        device_id: input.deviceId,
        venue_id: input.venueId,
        revoked_by: input.actorStaffId,
      },
    );
    await audit.record(
      {
        type: 'device.revoked',
        deviceId: input.deviceId,
        venueId: input.venueId,
        revokedBy: input.actorStaffId,
      },
      conn,
    );
    return true;
  }

  return {
    list(venueId) {
      const revokedSince = new Date(now().getTime() - REVOKED_HISTORY_MS);
      return listDevicesOfVenue(pool, venueId, revokedSince, LIST_LIMIT);
    },

    revoke(input) {
      return withTransaction(pool, (conn) => applyRevoke(conn, input, now()));
    },

    async heartbeat(token) {
      const deviceId = await findPairedDeviceId(pool, hashDeviceToken(token));
      if (deviceId === null) return null;
      await touchDevice(pool, deviceId, now());
      return findActiveDeviceById(pool, deviceId);
    },
  };
}
