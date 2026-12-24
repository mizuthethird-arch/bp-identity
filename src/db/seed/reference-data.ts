import type { RowDataPacket } from 'mysql2';
import { OWNER_LOCKED_PERMISSIONS } from '../../auth/permissions.js';
import type { DbPool } from '../pool.js';

export type RoleKey = 'owner' | 'floor' | 'kitchen';

/** Fixed ids so the dev venue's existing owner role keeps its id after the migration. */
export const ROLE_IDS: Record<RoleKey, string> = {
  owner: '22222222-2222-2222-2222-222222222222',
  floor: '33333333-3333-3333-3333-333333333333',
  kitchen: '44444444-4444-4444-4444-444444444444',
};

const ROLE_NAMES: Record<RoleKey, string> = {
  owner: 'Encargado',
  floor: 'Sala y barra',
  kitchen: 'Cocina',
};

export interface PermissionSeed {
  key: string;
  label: string;
  group: string;
  fromDesign: boolean;
  defaults: Record<RoleKey, boolean>;
}

const ALL = (owner: boolean, floor: boolean, kitchen: boolean): Record<RoleKey, boolean> => ({
  owner,
  floor,
  kitchen,
});

/** The blueprint's Roles & permissions matrix. Owner holds every key by default. */
export const PERMISSION_CATALOG: ReadonlyArray<PermissionSeed> = [
  {
    key: 'orders.view',
    label: 'View orders & live console',
    group: 'Orders',
    fromDesign: false,
    defaults: ALL(true, true, true),
  },
  {
    key: 'orders.take',
    label: 'Take orders (bar, table, phone)',
    group: 'Orders',
    fromDesign: true,
    defaults: ALL(true, true, false),
  },
  {
    key: 'console.status',
    label: 'Change status in the console',
    group: 'Orders',
    fromDesign: true,
    defaults: ALL(true, true, true),
  },
  {
    key: 'products.soldout',
    label: 'Mark sold out',
    group: 'Orders',
    fromDesign: true,
    defaults: ALL(true, true, true),
  },
  {
    key: 'orders.cancel',
    label: 'Cancel orders',
    group: 'Orders',
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'orders.pause',
    label: 'Pause online orders',
    group: 'Orders',
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'payments.collect',
    label: 'Charge (cash / card terminal), split bills',
    group: 'Payments',
    fromDesign: true,
    defaults: ALL(true, true, false),
  },
  {
    key: 'payments.comp',
    label: 'Invitations & discounts',
    group: 'Payments',
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'payments.refund',
    label: 'Refunds',
    group: 'Payments',
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'shifts.manage',
    label: 'Open / close shift, cash count',
    group: 'Payments',
    fromDesign: false,
    defaults: ALL(true, true, false),
  },
  {
    key: 'catalog.manage',
    label: 'Menu, products, prices, allergens',
    group: 'Management',
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'stock.adjust',
    label: 'Stock movements & counts',
    group: 'Management',
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'stock.manage',
    label: 'Stock items, suppliers, recipes',
    group: 'Management',
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'hours.manage',
    label: 'Hours, order rules, closures',
    group: 'Management',
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'reports.view',
    label: 'Reports & exports',
    group: 'Management',
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'customers.view',
    label: 'Customer list',
    group: 'Customers',
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'customers.privacy',
    label: 'GDPR data requests',
    group: 'Customers',
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'content.manage',
    label: 'Agenda, pages, FAQ, media',
    group: 'Content',
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'staff.manage',
    label: 'Staff, roles, PINs',
    group: 'Admin',
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'devices.manage',
    label: 'Pair / disconnect devices',
    group: 'Admin',
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'settings.manage',
    label: 'Bar data, demo mode, alerts',
    group: 'Admin',
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'audit.view',
    label: 'Audit log',
    group: 'Admin',
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'integrations.manage',
    label: 'Integrations, API keys, webhooks',
    group: 'Admin',
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'timeclock.self',
    label: 'Clock in / out',
    group: 'Staff (ext)',
    fromDesign: false,
    defaults: ALL(true, true, true),
  },
  {
    key: 'schedule.manage',
    label: 'Rota & tips',
    group: 'Staff (ext)',
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'reservations.manage',
    label: 'Reservations & RSVPs',
    group: 'Growth (ext)',
    fromDesign: false,
    defaults: ALL(true, true, false),
  },
  {
    key: 'growth.manage',
    label: 'Loyalty, promos, gift cards',
    group: 'Growth (ext)',
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'procurement.manage',
    label: 'Purchase orders & supplier invoices',
    group: 'Management',
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'fiscal.manage',
    label: 'Invoices, Z reports, accounting',
    group: 'Admin',
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'hardware.manage',
    label: 'Printers & stations',
    group: 'Admin',
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
];

/**
 * Writes the permission catalog, the three system roles of a venue and their default
 * grants. An existing permission keeps its label and group, but its owner-locked flag is
 * refreshed from OWNER_LOCKED_PERMISSIONS. Safe to run again.
 */
export async function seedReferenceData(pool: DbPool, venueId: string): Promise<void> {
  for (const permission of PERMISSION_CATALOG) {
    await pool.execute(
      `INSERT INTO permissions (\`key\`, label, grp, owner_locked, from_design)
       VALUES (?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE owner_locked = VALUES(owner_locked)`,
      [
        permission.key,
        permission.label,
        permission.group,
        OWNER_LOCKED_PERMISSIONS.includes(permission.key) ? 1 : 0,
        permission.fromDesign ? 1 : 0,
      ],
    );
  }

  for (const role of Object.keys(ROLE_IDS) as RoleKey[]) {
    await pool.execute(
      `INSERT IGNORE INTO roles (id, venue_id, \`key\`, name, is_system)
       VALUES (?, ?, ?, ?, 1)`,
      [ROLE_IDS[role], venueId, role, ROLE_NAMES[role]],
    );
    await pool.execute('UPDATE roles SET name = ?, is_system = 1 WHERE id = ?', [
      ROLE_NAMES[role],
      ROLE_IDS[role],
    ]);
    for (const permission of PERMISSION_CATALOG) {
      if (!permission.defaults[role]) continue;
      await pool.execute(
        'INSERT IGNORE INTO role_permissions (role_id, permission_key) VALUES (?, ?)',
        [ROLE_IDS[role], permission.key],
      );
    }
  }
}

/** The default venue of a development or test database. Its id matches the dev venue. */
export const FIRST_VENUE_ID = '11111111-1111-1111-1111-111111111111';
const FIRST_VENUE_NAME = 'Bar Praza';

/**
 * Inserts the default venue. A row that already exists is left as it is. Development and test
 * only: the seed script refuses to run in production.
 */
export async function ensureDefaultVenue(
  pool: DbPool,
  venueId = FIRST_VENUE_ID,
): Promise<string> {
  await pool.execute('INSERT IGNORE INTO venues (id, name) VALUES (?, ?)', [
    venueId,
    FIRST_VENUE_NAME,
  ]);
  return venueId;
}

/** Seeds the first venue of the database. Throws when no venue exists yet. */
export async function seedFirstVenue(pool: DbPool): Promise<string> {
  const [rows] = await pool.query<RowDataPacket[]>('SELECT id FROM venues ORDER BY id LIMIT 1');
  const venueId = String(rows[0]?.['id'] ?? '');
  if (venueId === '') {
    throw new Error('No venue exists yet; create the venue before seeding roles');
  }
  await seedReferenceData(pool, venueId);
  return venueId;
}
