import { randomUUID } from 'node:crypto';
import type { DbPool } from '../../src/db/pool.js';

// Orders written straight to the table, so each test states exactly the rows it needs.

export interface OrderSeed {
  venueId: string;
  number: string;
  /** Business date, YYYY-MM-DD. */
  date: string;
  /** When the order was placed, as an ISO instant. */
  placedAt: string;
  totalCents: number;
  channel?: string;
  status?: string;
  customerName?: string | null;
  isDemo?: boolean;
  isAsap?: boolean;
  pickupAt?: string;
  cancelledAt?: string;
}

const instant = (value: string | undefined): Date | null =>
  value === undefined ? null : new Date(value);

export async function insertOrder(pool: DbPool, seed: OrderSeed): Promise<string> {
  const id = randomUUID();
  await pool.query(
    `INSERT INTO ordering_orders
       (id, venue_id, number, business_date, channel, status, customer_name,
        subtotal_cents, total_cents, is_demo, is_asap, pickup_at, cancelled_at, placed_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      seed.venueId,
      seed.number,
      seed.date,
      seed.channel ?? 'app',
      seed.status ?? 'new',
      seed.customerName ?? null,
      seed.totalCents,
      seed.totalCents,
      seed.isDemo === true ? 1 : 0,
      seed.isAsap === true ? 1 : 0,
      instant(seed.pickupAt),
      instant(seed.cancelledAt),
      new Date(seed.placedAt),
    ],
  );
  return id;
}

export async function clearOrders(pool: DbPool, venueIds: ReadonlyArray<string>): Promise<void> {
  await pool.query(`DELETE FROM ordering_orders WHERE venue_id IN (?)`, [venueIds]);
}
