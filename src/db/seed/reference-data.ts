import type { RowDataPacket } from 'mysql2';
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
  ownerLocked: boolean;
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
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, true, true),
  },
  {
    key: 'orders.take',
    label: 'Take orders (bar, table, phone)',
    group: 'Orders',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, true, false),
  },
  {
    key: 'console.status',
    label: 'Change status in the console',
    group: 'Orders',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, true, true),
  },
  {
    key: 'products.soldout',
    label: 'Mark sold out',
    group: 'Orders',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, true, true),
  },
  {
    key: 'orders.cancel',
    label: 'Cancel orders',
    group: 'Orders',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'orders.pause',
    label: 'Pause online orders',
    group: 'Orders',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'payments.collect',
    label: 'Charge (cash / card terminal), split bills',
    group: 'Payments',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, true, false),
  },
  {
    key: 'payments.comp',
    label: 'Invitations & discounts',
    group: 'Payments',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'payments.refund',
    label: 'Refunds',
    group: 'Payments',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'shifts.manage',
    label: 'Open / close shift, cash count',
    group: 'Payments',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, true, false),
  },
  {
    key: 'catalog.manage',
    label: 'Menu, products, prices, allergens',
    group: 'Management',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'stock.adjust',
    label: 'Stock movements & counts',
    group: 'Management',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'stock.manage',
    label: 'Stock items, suppliers, recipes',
    group: 'Management',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'hours.manage',
    label: 'Hours, order rules, closures',
    group: 'Management',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'reports.view',
    label: 'Reports & exports',
    group: 'Management',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'customers.view',
    label: 'Customer list',
    group: 'Customers',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'customers.privacy',
    label: 'GDPR data requests',
    group: 'Customers',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'content.manage',
    label: 'Agenda, pages, FAQ, media',
    group: 'Content',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'staff.manage',
    label: 'Staff, roles, PINs',
    group: 'Admin',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'devices.manage',
    label: 'Pair / disconnect devices',
    group: 'Admin',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'settings.manage',
    label: 'Bar data, demo mode, alerts',
    group: 'Admin',
    ownerLocked: true,
    fromDesign: true,
    defaults: ALL(true, false, false),
  },
  {
    key: 'audit.view',
    label: 'Audit log',
    group: 'Admin',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'integrations.manage',
    label: 'Integrations, API keys, webhooks',
    group: 'Admin',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'timeclock.self',
    label: 'Clock in / out',
    group: 'Staff (ext)',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, true, true),
  },
  {
    key: 'schedule.manage',
    label: 'Rota & tips',
    group: 'Staff (ext)',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'reservations.manage',
    label: 'Reservations & RSVPs',
    group: 'Growth (ext)',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, true, false),
  },
  {
    key: 'growth.manage',
    label: 'Loyalty, promos, gift cards',
    group: 'Growth (ext)',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'procurement.manage',
    label: 'Purchase orders & supplier invoices',
    group: 'Management',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'fiscal.manage',
    label: 'Invoices, Z reports, accounting',
    group: 'Admin',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
  {
    key: 'hardware.manage',
    label: 'Printers & stations',
    group: 'Admin',
    ownerLocked: true,
    fromDesign: false,
    defaults: ALL(true, false, false),
  },
];

/**
 * Writes the permission catalog, the three system roles of a venue and their default
 * grants. Rows that already exist are left alone, so this can run again safely.
 */
export async function seedReferenceData(pool: DbPool, venueId: string): Promise<void> {
  await seedVenueDefaults(pool, venueId);
  for (const permission of PERMISSION_CATALOG) {
    await pool.execute(
      `INSERT IGNORE INTO identity_permissions (\`key\`, label, grp, owner_locked, from_design)
       VALUES (?, ?, ?, ?, ?)`,
      [
        permission.key,
        permission.label,
        permission.group,
        permission.ownerLocked ? 1 : 0,
        permission.fromDesign ? 1 : 0,
      ],
    );
  }

  for (const role of Object.keys(ROLE_IDS) as RoleKey[]) {
    await pool.execute(
      `INSERT IGNORE INTO identity_roles (id, venue_id, \`key\`, name, is_system)
       VALUES (?, ?, ?, ?, 1)`,
      [ROLE_IDS[role], venueId, role, ROLE_NAMES[role]],
    );
    await pool.execute('UPDATE identity_roles SET name = ?, is_system = 1 WHERE id = ?', [
      ROLE_NAMES[role],
      ROLE_IDS[role],
    ]);
    for (const permission of PERMISSION_CATALOG) {
      if (!permission.defaults[role]) continue;
      await pool.execute(
        'INSERT IGNORE INTO identity_role_permissions (role_id, permission) VALUES (?, ?)',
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
export async function ensureDefaultVenue(pool: DbPool): Promise<string> {
  await pool.execute('INSERT IGNORE INTO venue_venues (id, name) VALUES (?, ?)', [
    FIRST_VENUE_ID,
    FIRST_VENUE_NAME,
  ]);
  return FIRST_VENUE_ID;
}

/** Seeds the first venue of the database. Throws when no venue exists yet. */
export async function seedFirstVenue(pool: DbPool): Promise<string> {
  const [rows] = await pool.query<RowDataPacket[]>(
    'SELECT id FROM venue_venues ORDER BY id LIMIT 1',
  );
  const venueId = String(rows[0]?.['id'] ?? '');
  if (venueId === '') {
    throw new Error('No venue exists yet; create the venue before seeding roles');
  }
  await seedReferenceData(pool, venueId);
  return venueId;
}

/** Demo venue settings and weekly hours. Friday to Sunday hours are an assumption until confirmed. */
export async function seedVenueDefaults(pool: DbPool, venueId: string): Promise<void> {
  await pool.execute(
    'INSERT IGNORE INTO venue_settings (venue_id, demo_mode, accepting_orders, min_prep_minutes) VALUES (?, 1, 1, 20)',
    [venueId],
  );
  const weekly: Array<{ weekday: number; opens: string; closes: string }> = [
    { weekday: 1, opens: '12:00:00', closes: '00:00:00' },
    { weekday: 2, opens: '12:00:00', closes: '00:00:00' },
    { weekday: 3, opens: '12:00:00', closes: '00:00:00' },
    { weekday: 4, opens: '12:00:00', closes: '00:00:00' },
    { weekday: 5, opens: '12:00:00', closes: '02:00:00' },
    { weekday: 6, opens: '12:00:00', closes: '02:00:00' },
    { weekday: 7, opens: '12:00:00', closes: '02:00:00' },
  ];
  for (const day of weekly) {
    await pool.execute(
      `INSERT IGNORE INTO venue_opening_hours (id, venue_id, weekday, opens_at, closes_at, is_open, applies_to)
       VALUES (UUID(), ?, ?, ?, ?, 1, 'venue')`,
      [venueId, day.weekday, day.opens, day.closes],
    );
  }
}
