/**
 * Authoritative TypeScript implementation for 01-domain-modeling-fields-timestamps-ids.md.
 * Single source of truth imported statically by verification suites and services.
 */

import { z } from 'zod';
import crypto from 'node:crypto';

/**
 * Signed 64-bit PostgreSQL BIGINT limits (-9,223,372,036,854,775,808 to +9,223,372,036,854,775,807).
 * We also enforce a safe pre-multiplication ceiling (PG_BIGINT_SAFE_AMOUNT_MAX = 10^15 minor units)
 * on individual monetary inputs so intermediate multiplication by 10_000n basis points never overflows.
 */
export const PG_BIGINT_MIN = -BigInt("9223372036854775808");
export const PG_BIGINT_MAX = BigInt("9223372036854775807");
export const PG_BIGINT_SAFE_INPUT_MAX = BigInt(900000000000000); // 9 * 10^14 minor units ($9 trillion)

export function assertPgBigIntRange(
  value: bigint,
  fieldName: string,
  options: { allowNegative?: boolean; maxSafeInput?: boolean } = {}
): void {
  const minAllowed = options.allowNegative ? PG_BIGINT_MIN : BigInt(0);
  const maxAllowed = options.maxSafeInput ? PG_BIGINT_SAFE_INPUT_MAX : PG_BIGINT_MAX;
  if (value < minAllowed || value > maxAllowed) {
    throw new Error(
      `PG_BIGINT_RANGE_ERROR: Field "${fieldName}" (${value.toString()}) is outside allowed range [${minAllowed.toString()}, ${maxAllowed.toString()}]`
    );
  }
}

/**
 * ISO-4217 Currency Exponent Registry stored in an immutable Map (never a plain object with 'in' checks,
 * which is vulnerable to Object.prototype property names like "toString", "valueOf", or "constructor").
 */
export const CURRENCY_EXPONENTS_MAP: ReadonlyMap<string, 0 | 2 | 3> = new Map<string, 0 | 2 | 3>([
  ['JPY', 0], ['KRW', 0], ['VND', 0], ['CLP', 0], ['ISK', 0],
  ['USD', 2], ['EUR', 2], ['GBP', 2], ['INR', 2], ['CAD', 2], ['AUD', 2], ['SGD', 2], ['CHF', 2],
  ['BHD', 3], ['KWD', 3], ['OMR', 3], ['JOD', 3], ['TND', 3],
]);

export function getCurrencyExponentStrict(currencyCode: string): 0 | 2 | 3 {
  if (typeof currencyCode !== 'string' || !/^[A-Z]{3}$/.test(currencyCode)) {
    throw new Error(`UNSUPPORTED_CURRENCY_CODE: "${String(currencyCode)}" is not a valid 3-letter ISO-4217 code`);
  }
  const exponent = CURRENCY_EXPONENTS_MAP.get(currencyCode);
  if (exponent === undefined) {
    throw new Error(`UNSUPPORTED_CURRENCY_CODE: "${currencyCode}" is not in the supported currency registry`);
  }
  return exponent;
}

export const FieldSchemas = {
  id: z.string().uuid({ message: 'Invalid UUID identifier' }),

  email: z
    .string()
    .trim()
    .min(3)
    .max(254)
    .transform((v: string) => v.normalize('NFKC').toLowerCase())
    .pipe(z.string().email()),

  e164Phone: z
    .string()
    .trim()
    .regex(/^\+[1-9]\d{6,14}$/, 'Phone must be in E.164 format (e.g. +14155552671)'),

  currencyCode: z
    .string()
    .trim()
    .toUpperCase()
    .refine((code: string) => /^[A-Z]{3}$/.test(code) && CURRENCY_EXPONENTS_MAP.has(code), {
      message: 'Unsupported or invalid ISO-4217 currency code',
    }),

  nonNegativeMoneyMinor: z
    .union([z.number().int().nonnegative().safe(), z.string().regex(/^\d{1,19}$/)])
    .transform((v: number | string) => BigInt(v))
    .refine((val: bigint) => val >= BigInt(0) && val <= PG_BIGINT_SAFE_INPUT_MAX, {
      message: 'Monetary amount exceeds safe PostgreSQL BIGINT bounds',
    }),

  signedMoneyMinor: z
    .union([z.number().int().safe(), z.string().regex(/^-?\d{1,19}$/)])
    .transform((v: number | string) => BigInt(v))
    .refine((val: bigint) => val >= -PG_BIGINT_SAFE_INPUT_MAX && val <= PG_BIGINT_SAFE_INPUT_MAX, {
      message: 'Signed monetary amount exceeds safe PostgreSQL BIGINT bounds',
    }),

  percentageBasisPoints: z
    .number()
    .int()
    .min(0, 'Basis points cannot be negative')
    .max(10_000, 'Percentage basis points cannot exceed 10,000 (100.00%)'),

  strictIsoUtcTimestamp: z
    .string()
    .datetime({ offset: false, message: 'Timestamp must be strict UTC ending with Z' }),

  isoTimestampNormalizedToUtc: z
    .string()
    .datetime({ offset: true })
    .transform((v: string) => {
      const parsed = new Date(v);
      if (Number.isNaN(parsed.getTime())) {
        throw new Error('Invalid ISO timestamp');
      }
      return parsed.toISOString();
    }),
};

export type TaxPricingPolicy = 'TAX_EXCLUSIVE' | 'TAX_INCLUSIVE';
export type TaxRoundingMode = 'HALF_EVEN' | 'HALF_UP' | 'FLOOR';

export interface LineItemInput {
  lineId: string;
  skuId: string;
  quantity: bigint;
  unitPriceMinor: bigint; // Authoritative price from DB, >= 0n
  taxRateBps: bigint;     // 0n..10_000n (e.g., 1800n = 18.00% GST)
}

export interface CalculatedLineItem {
  lineId: string;
  skuId: string;
  quantity: bigint;
  unitPriceMinor: bigint;
  lineSubtotalMinor: bigint;
  proratedDiscountMinor: bigint;
  lineNetMinor: bigint;
  lineTaxMinor: bigint;
  lineTotalMinor: bigint;
}

export interface OrderCalculationInput {
  currencyCode: string;
  taxPolicy: TaxPricingPolicy;
  taxRoundingMode?: TaxRoundingMode; // Defaults to 'HALF_EVEN'; configurable per tax jurisdiction
  items: LineItemInput[];
  discountBps: bigint;               // 0n..10_000n
  fixedDiscountMinor?: bigint;       // Optional fixed voucher amount >= 0n
  maxDiscountCapMinor: bigint | null;
  shippingMinor: bigint;             // >= 0n
  shippingTaxRateBps: bigint;        // 0n..10_000n
}

export interface OrderCalculationResult {
  currencyCode: string;
  currencyExponent: 0 | 2 | 3;
  taxPolicy: TaxPricingPolicy;
  taxRoundingMode: TaxRoundingMode;
  lines: CalculatedLineItem[];
  subtotalMinor: bigint;
  totalDiscountMinor: bigint;
  netMerchandiseMinor: bigint;
  merchandiseTaxMinor: bigint;
  shippingNetMinor: bigint;
  shippingTaxMinor: bigint;
  totalTaxMinor: bigint;
  grandTotalMinor: bigint;
}

/**
 * Configurable integer division with explicit rounding mode ('HALF_EVEN', 'HALF_UP', 'FLOOR').
 */
export function divRoundBigInt(
  numerator: bigint,
  denominator: bigint,
  mode: TaxRoundingMode = 'HALF_EVEN'
): bigint {
  if (denominator <= BigInt(0)) throw new Error('Denominator must be a positive BigInt');
  const isNegative = numerator < BigInt(0);
  const absNum = isNegative ? -numerator : numerator;

  const quotient = absNum / denominator;
  const remainder = absNum % denominator;

  if (remainder === BigInt(0)) {
    return isNegative ? -quotient : quotient;
  }

  let rounded = quotient;
  if (mode === 'FLOOR') {
    rounded = isNegative ? quotient + BigInt(1) : quotient;
  } else if (mode === 'HALF_UP') {
    if (remainder * BigInt(2) >= denominator) {
      rounded = quotient + BigInt(1);
    }
  } else {
    // HALF_EVEN (Banker's rounding)
    const twiceRemainder = remainder * BigInt(2);
    if (twiceRemainder > denominator) {
      rounded = quotient + BigInt(1);
    } else if (twiceRemainder === denominator && quotient % BigInt(2) !== BigInt(0)) {
      rounded = quotient + BigInt(1);
    }
  }

  const result = isNegative ? -rounded : rounded;
  assertPgBigIntRange(result, 'divRoundBigIntResult', { allowNegative: true });
  return result;
}

export function divRoundHalfEven(numerator: bigint, denominator: bigint): bigint {
  return divRoundBigInt(numerator, denominator, 'HALF_EVEN');
}

export function calculateOrderTotals(input: OrderCalculationInput): OrderCalculationResult {
  const currencyExponent = getCurrencyExponentStrict(input.currencyCode);
  const roundingMode: TaxRoundingMode = input.taxRoundingMode ?? 'HALF_EVEN';

  if (input.items.length === 0 || input.items.length > 1000) {
    throw new Error('Order must contain between 1 and 1000 line items');
  }
  if (input.discountBps < BigInt(0) || input.discountBps > BigInt(10000)) {
    throw new Error(`Invalid discountBps: ${input.discountBps}. Must be between 0 and 10000`);
  }
  if (input.fixedDiscountMinor !== undefined) {
    assertPgBigIntRange(input.fixedDiscountMinor, 'fixedDiscountMinor', { maxSafeInput: true });
  }
  assertPgBigIntRange(input.shippingMinor, 'shippingMinor', { maxSafeInput: true });
  if (input.shippingTaxRateBps < BigInt(0) || input.shippingTaxRateBps > BigInt(10000)) {
    throw new Error('shippingTaxRateBps must be between 0 and 10000');
  }
  if (input.maxDiscountCapMinor !== null) {
    assertPgBigIntRange(input.maxDiscountCapMinor, 'maxDiscountCapMinor', { maxSafeInput: true });
  }

  let subtotalMinor = BigInt(0);
  const lineSubtotals: bigint[] = [];

  for (const item of input.items) {
    if (item.quantity <= BigInt(0) || item.quantity > BigInt(1000000000)) {
      throw new Error(`Line ${item.lineId}: quantity must be between 1 and 1,000,000,000`);
    }
    assertPgBigIntRange(item.unitPriceMinor, `item[${item.lineId}].unitPriceMinor`, { maxSafeInput: true });
    if (item.taxRateBps < BigInt(0) || item.taxRateBps > BigInt(10000)) {
      throw new Error(`Line ${item.lineId}: taxRateBps must be between 0 and 10000`);
    }
    const lineSub = item.quantity * item.unitPriceMinor;
    assertPgBigIntRange(lineSub, `item[${item.lineId}].lineSubtotalMinor`, { maxSafeInput: true });
    lineSubtotals.push(lineSub);
    subtotalMinor += lineSub;
    assertPgBigIntRange(subtotalMinor, 'subtotalMinor', { maxSafeInput: true });
  }

  const pctDiscount = divRoundBigInt(subtotalMinor * input.discountBps, BigInt(10000), roundingMode);
  let totalDiscountMinor = pctDiscount + (input.fixedDiscountMinor ?? BigInt(0));
  if (input.maxDiscountCapMinor !== null && totalDiscountMinor > input.maxDiscountCapMinor) {
    totalDiscountMinor = input.maxDiscountCapMinor;
  }
  if (totalDiscountMinor > subtotalMinor) {
    totalDiscountMinor = subtotalMinor;
  }

  const allocatedDiscounts = allocateProratedAmountExact(lineSubtotals, subtotalMinor, totalDiscountMinor);

  const lines: CalculatedLineItem[] = [];
  let netMerchandiseMinor = BigInt(0);
  let merchandiseTaxMinor = BigInt(0);

  for (let i = 0; i < input.items.length; i++) {
    const item = input.items[i];
    const lineSubtotalMinor = lineSubtotals[i];
    const proratedDiscountMinor = allocatedDiscounts[i];
    const afterDiscountMinor = lineSubtotalMinor - proratedDiscountMinor;

    let lineNetMinor: bigint;
    let lineTaxMinor: bigint;
    let lineTotalMinor: bigint;

    if (input.taxPolicy === 'TAX_EXCLUSIVE') {
      lineNetMinor = afterDiscountMinor;
      lineTaxMinor = divRoundBigInt(lineNetMinor * item.taxRateBps, BigInt(10000), roundingMode);
      lineTotalMinor = lineNetMinor + lineTaxMinor;
    } else {
      lineTotalMinor = afterDiscountMinor;
      lineNetMinor = divRoundBigInt(lineTotalMinor * BigInt(10000), BigInt(10000) + item.taxRateBps, roundingMode);
      lineTaxMinor = lineTotalMinor - lineNetMinor;
    }

    netMerchandiseMinor += lineNetMinor;
    merchandiseTaxMinor += lineTaxMinor;

    lines.push({
      lineId: item.lineId,
      skuId: item.skuId,
      quantity: item.quantity,
      unitPriceMinor: item.unitPriceMinor,
      lineSubtotalMinor,
      proratedDiscountMinor,
      lineNetMinor,
      lineTaxMinor,
      lineTotalMinor,
    });
  }

  let shippingNetMinor: bigint;
  let shippingTaxMinor: bigint;
  if (input.taxPolicy === 'TAX_EXCLUSIVE') {
    shippingNetMinor = input.shippingMinor;
    shippingTaxMinor = divRoundBigInt(shippingNetMinor * input.shippingTaxRateBps, BigInt(10000), roundingMode);
  } else {
    shippingNetMinor = divRoundBigInt(input.shippingMinor * BigInt(10000), BigInt(10000) + input.shippingTaxRateBps, roundingMode);
    shippingTaxMinor = input.shippingMinor - shippingNetMinor;
  }

  const totalTaxMinor = merchandiseTaxMinor + shippingTaxMinor;
  const grandTotalMinor = netMerchandiseMinor + shippingNetMinor + totalTaxMinor;
  assertPgBigIntRange(grandTotalMinor, 'grandTotalMinor');

  return {
    currencyCode: input.currencyCode,
    currencyExponent,
    taxPolicy: input.taxPolicy,
    taxRoundingMode: roundingMode,
    lines,
    subtotalMinor,
    totalDiscountMinor,
    netMerchandiseMinor,
    merchandiseTaxMinor,
    shippingNetMinor,
    shippingTaxMinor,
    totalTaxMinor,
    grandTotalMinor,
  };
}

/**
 * Largest Remainder Method for Exact Proration:
 * Guarantees sum(allocated) === targetTotal with zero rounding drift.
 */
export function allocateProratedAmountExact(
  weights: bigint[],
  totalWeight: bigint,
  targetTotal: bigint
): bigint[] {
  assertPgBigIntRange(totalWeight, 'totalWeight', { maxSafeInput: true });
  assertPgBigIntRange(targetTotal, 'targetTotal', { maxSafeInput: true });

  if (weights.length === 0) {
    if (targetTotal > BigInt(0) || totalWeight > BigInt(0)) {
      throw new Error('PRORATION_REJECTED: Cannot allocate non-zero amount across an empty weights array');
    }
    return [];
  }
  if (targetTotal === BigInt(0)) {
    return weights.map(() => BigInt(0));
  }
  if (totalWeight === BigInt(0)) {
    throw new Error('PRORATION_REJECTED: Cannot prorate positive targetTotal when totalWeight is 0');
  }

  let verifiedWeightSum = BigInt(0);
  for (const w of weights) {
    assertPgBigIntRange(w, 'lineWeight', { maxSafeInput: true });
    verifiedWeightSum += w;
  }
  if (verifiedWeightSum !== totalWeight) {
    throw new Error('PRORATION_REJECTED: Sum of weights does not match totalWeight');
  }

  const floors: bigint[] = [];
  const remainders: { index: number; rem: bigint }[] = [];
  let sumFloors = BigInt(0);

  for (let i = 0; i < weights.length; i++) {
    const numerator = weights[i] * targetTotal;
    const fl = numerator / totalWeight;
    const rem = numerator % totalWeight;
    floors.push(fl);
    remainders.push({ index: i, rem });
    sumFloors += fl;
  }

  const leftover = Number(targetTotal - sumFloors);
  remainders.sort((a, b) => {
    if (b.rem !== a.rem) return b.rem > a.rem ? 1 : -1;
    return a.index - b.index;
  });

  for (let i = 0; i < leftover; i++) {
    floors[remainders[i].index] += BigInt(1);
  }

  return floors;
}

export interface LineRefundState {
  lineId: string;
  capturedQuantity: bigint;
  capturedNetMinor: bigint;
  capturedTaxMinor: bigint;
  alreadyRefundedQuantity: bigint;
  alreadyRefundedNetMinor: bigint;
  alreadyRefundedTaxMinor: bigint;
}

export interface CreditNoteLine {
  lineId: string;
  refundQuantity: bigint;
  refundNetMinor: bigint;
  refundTaxMinor: bigint;
  refundTotalMinor: bigint;
}

export function calculatePartialRefundCreditNote(
  lineState: LineRefundState,
  requestedQuantityToRefund: bigint,
  roundingMode: TaxRoundingMode = 'HALF_EVEN'
): CreditNoteLine {
  if (requestedQuantityToRefund <= BigInt(0)) {
    throw new Error('Refund quantity must be positive');
  }
  if (
    lineState.capturedQuantity <= BigInt(0) ||
    lineState.alreadyRefundedQuantity < BigInt(0) ||
    lineState.alreadyRefundedQuantity > lineState.capturedQuantity ||
    lineState.capturedNetMinor < BigInt(0) ||
    lineState.alreadyRefundedNetMinor < BigInt(0) ||
    lineState.alreadyRefundedNetMinor > lineState.capturedNetMinor ||
    lineState.capturedTaxMinor < BigInt(0) ||
    lineState.alreadyRefundedTaxMinor < BigInt(0) ||
    lineState.alreadyRefundedTaxMinor > lineState.capturedTaxMinor
  ) {
    throw new Error(
      `INVALID_LINE_REFUND_STATE: Line ${lineState.lineId} has negative or over-refunded baseline quantities/amounts`
    );
  }
  const remainingQty = lineState.capturedQuantity - lineState.alreadyRefundedQuantity;
  if (requestedQuantityToRefund > remainingQty) {
    throw new Error(
      `Cannot refund ${requestedQuantityToRefund} units; only ${remainingQty} refundable units remain on line ${lineState.lineId}`
    );
  }

  const remainingNet = lineState.capturedNetMinor - lineState.alreadyRefundedNetMinor;
  const remainingTax = lineState.capturedTaxMinor - lineState.alreadyRefundedTaxMinor;
  const isFinalLineRefund = requestedQuantityToRefund === remainingQty;

  const rawRefundNet = isFinalLineRefund
    ? remainingNet
    : divRoundBigInt(lineState.capturedNetMinor * requestedQuantityToRefund, lineState.capturedQuantity, roundingMode);

  const rawRefundTax = isFinalLineRefund
    ? remainingTax
    : divRoundBigInt(lineState.capturedTaxMinor * requestedQuantityToRefund, lineState.capturedQuantity, roundingMode);

  const refundNetMinor = rawRefundNet > remainingNet ? remainingNet : rawRefundNet < BigInt(0) ? BigInt(0) : rawRefundNet;
  const refundTaxMinor = rawRefundTax > remainingTax ? remainingTax : rawRefundTax < BigInt(0) ? BigInt(0) : rawRefundTax;

  return {
    lineId: lineState.lineId,
    refundQuantity: requestedQuantityToRefund,
    refundNetMinor,
    refundTaxMinor,
    refundTotalMinor: refundNetMinor + refundTaxMinor,
  };
}

export function generateUuidV7(nowMs: number = Date.now()): string {
  const bytes = crypto.randomBytes(16);
  const timeBig = BigInt(nowMs);

  bytes[0] = Number((timeBig >> BigInt(40)) & BigInt("0xff"));
  bytes[1] = Number((timeBig >> BigInt(32)) & BigInt("0xff"));
  bytes[2] = Number((timeBig >> BigInt(24)) & BigInt("0xff"));
  bytes[3] = Number((timeBig >> BigInt(16)) & BigInt("0xff"));
  bytes[4] = Number((timeBig >> BigInt(8)) & BigInt("0xff"));
  bytes[5] = Number(timeBig & BigInt("0xff"));

  bytes[6] = (bytes[6] & 0x0f) | 0x70;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;

  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function generateOtpCode(
  digits: 6 | 8 = 6,
  pepperSecret: string,
  contextId: string,
  ttlMs: number = 5 * 60 * 1000
): {
  code: string;
  hmacDigest: string;
  expiresAt: Date;
} {
  if (!pepperSecret || pepperSecret.length < 32) {
    throw new Error('OTP_CONFIG_ERROR: pepperSecret must be at least 32 characters');
  }
  if (!contextId || contextId.trim().length === 0) {
    throw new Error('OTP_CONFIG_ERROR: contextId must be non-empty to bind OTP to purpose/user');
  }
  if (!Number.isInteger(ttlMs) || ttlMs <= 0 || ttlMs > 15 * 60 * 1000) {
    throw new Error('OTP_CONFIG_ERROR: ttlMs must be between 1ms and 900,000ms (15 minutes)');
  }
  const max = 10 ** digits;
  const rawInt = crypto.randomInt(0, max);
  const code = rawInt.toString().padStart(digits, '0');
  const hmacDigest = crypto
    .createHmac('sha256', pepperSecret)
    .update(`${contextId}:${code}`)
    .digest('hex');
  const expiresAt = new Date(Date.now() + ttlMs);
  return { code, hmacDigest, expiresAt };
}

/**
 * Pure Constant-Time OTP Digest Verifier:
 * - expiresAt is MANDATORY (never optional).
 * - Explicitly rejects Invalid Date (where Number.isNaN(expiresAt.getTime()) is true!).
 */
export function verifyOtpCodeConstantTime(
  submittedCode: string,
  expectedHmacHex: string,
  pepperSecret: string,
  contextId: string,
  expiresAt: Date,
  nowMs: number = Date.now()
): boolean {
  if (!pepperSecret || pepperSecret.length < 32) {
    throw new Error('OTP_CONFIG_ERROR: pepperSecret must be at least 32 characters');
  }
  if (!contextId || contextId.trim().length === 0) {
    return false;
  }
  // CRITICAL: Reject missing Date or Invalid Date (NaN timestamp would make nowMs > NaN evaluate to false!)
  if (!(expiresAt instanceof Date) || Number.isNaN(expiresAt.getTime())) {
    return false;
  }
  if (nowMs >= expiresAt.getTime()) {
    return false;
  }
  if (!/^\d{6,8}$/.test(submittedCode) || !/^[0-9a-fA-F]{64}$/.test(expectedHmacHex)) {
    return false;
  }
  const actualHmac = crypto
    .createHmac('sha256', pepperSecret)
    .update(`${contextId}:${submittedCode}`)
    .digest();
  const expectedBuffer = Buffer.from(expectedHmacHex, 'hex');
  if (actualHmac.length !== expectedBuffer.length) return false;
  return crypto.timingSafeEqual(actualHmac, expectedBuffer);
}

export interface StoredOtpChallengeRecord {
  challengeId: string;
  contextId: string; // e.g., "tenant_1:user_1:password_reset"
  hmacDigest: string;
  expiresAt: Date;
  status: 'ACTIVE' | 'CONSUMED' | 'LOCKED_MAX_ATTEMPTS';
  failedAttempts: number;
  maxAttempts: number;
}

export interface OtpChallengeStore {
  /**
   * Executes inside a single database transaction with FOR UPDATE row lock on challengeId.
   */
  withLockedChallenge<T>(
    challengeId: string,
    fn: (
      record: StoredOtpChallengeRecord | null,
      updateRecord: (patch: Partial<Pick<StoredOtpChallengeRecord, 'status' | 'failedAttempts'>>) => Promise<void>
    ) => Promise<T>
  ): Promise<T>;
}

/**
 * Atomic OTP Verification, Brute-Force Attempt Throttling & Single-Use Consumption:
 * Prevents OTP replay and concurrent race conditions by locking the challenge row,
 * enforcing maxAttempts, and marking status = 'CONSUMED' in the same transaction.
 */
export async function verifyAndConsumeOtpAtomically(params: {
  challengeId: string;
  expectedContextId: string;
  submittedCode: string;
  pepperSecret: string;
  store: OtpChallengeStore;
  nowMs?: number;
}): Promise<
  | { verified: true }
  | {
      verified: false;
      reason:
        | 'CHALLENGE_NOT_FOUND'
        | 'ALREADY_CONSUMED_REPLAY_BLOCKED'
        | 'LOCKED_MAX_ATTEMPTS'
        | 'CONTEXT_MISMATCH'
        | 'EXPIRED_OR_INVALID_DATE'
        | 'INVALID_CODE';
    }
> {
  if (!params.pepperSecret || params.pepperSecret.length < 32) {
    throw new Error('OTP_CONFIG_ERROR: pepperSecret must be at least 32 characters');
  }
  const nowMs = params.nowMs ?? Date.now();

  return params.store.withLockedChallenge(params.challengeId, async (record, updateRecord) => {
    if (!record) {
      return { verified: false, reason: 'CHALLENGE_NOT_FOUND' };
    }
    if (record.status === 'CONSUMED') {
      return { verified: false, reason: 'ALREADY_CONSUMED_REPLAY_BLOCKED' };
    }
    if (record.status === 'LOCKED_MAX_ATTEMPTS' || record.failedAttempts >= record.maxAttempts) {
      return { verified: false, reason: 'LOCKED_MAX_ATTEMPTS' };
    }
    if (record.contextId !== params.expectedContextId) {
      return { verified: false, reason: 'CONTEXT_MISMATCH' };
    }
    if (!(record.expiresAt instanceof Date) || Number.isNaN(record.expiresAt.getTime()) || nowMs >= record.expiresAt.getTime()) {
      return { verified: false, reason: 'EXPIRED_OR_INVALID_DATE' };
    }

    const matched = verifyOtpCodeConstantTime(
      params.submittedCode,
      record.hmacDigest,
      params.pepperSecret,
      params.expectedContextId,
      record.expiresAt,
      nowMs
    );

    if (!matched) {
      const nextFailed = record.failedAttempts + 1;
      const nextStatus = nextFailed >= record.maxAttempts ? 'LOCKED_MAX_ATTEMPTS' : 'ACTIVE';
      await updateRecord({ failedAttempts: nextFailed, status: nextStatus });
      return {
        verified: false,
        reason: nextStatus === 'LOCKED_MAX_ATTEMPTS' ? 'LOCKED_MAX_ATTEMPTS' : 'INVALID_CODE',
      };
    }

    // Atomically consume the OTP so a second replay or concurrent request fails with ALREADY_CONSUMED_REPLAY_BLOCKED
    await updateRecord({ status: 'CONSUMED' });
    return { verified: true };
  });
}

export interface StateTransitionRule<TState extends string, TContext> {
  from: readonly TState[];
  to: TState;
  allowedRoles: readonly string[];
  guard?: (ctx: TContext) => { ok: boolean; reason?: string };
}

export async function executeDomainStateTransition<TState extends string, TContext>(params: {
  tenantId: string;
  actorUserId: string;
  resolveVerifiedActorRoles: (tenantId: string, actorUserId: string) => Promise<readonly string[]>;
  entityName: string;
  entityId: string;
  currentState: TState;
  targetState: TState;
  currentVersion: number;
  expectedVersion: number;
  context: TContext;
  rules: readonly StateTransitionRule<TState, TContext>[];
  persistTransitionConditionally: (update: {
    tenantId: string;
    entityId: string;
    expectedCurrentState: TState;
    expectedVersion: number;
    nextState: TState;
    nextVersion: number;
    auditEvent: string;
  }) => Promise<{ updatedRowCount: number }>;
}): Promise<{
  nextState: TState;
  nextVersion: number;
  auditEvent: string;
}> {
  if (!Number.isInteger(params.expectedVersion) || params.expectedVersion < 0) {
    throw new Error('STATE_INVALID_EXPECTED_VERSION');
  }
  if (params.currentVersion !== params.expectedVersion) {
    throw new Error(
      `STATE_CONFLICT_STALE_VERSION: ${params.entityName} (${params.entityId}) expected v${params.expectedVersion}, found v${params.currentVersion}`
    );
  }

  const verifiedRoles = await params.resolveVerifiedActorRoles(params.tenantId, params.actorUserId);
  if (verifiedRoles.length === 0) {
    throw new Error('TRANSITION_ROLE_DENIED: Actor has no active roles in tenant');
  }

  const matchingRule = params.rules.find(
    (r) => r.to === params.targetState && r.from.includes(params.currentState)
  );
  if (!matchingRule) {
    throw new Error(
      `ILLEGAL_STATE_TRANSITION: Cannot transition ${params.entityName} from "${params.currentState}" to "${params.targetState}"`
    );
  }

  const hasRole = verifiedRoles.some((role) => matchingRule.allowedRoles.includes(role));
  if (!hasRole) {
    throw new Error(
      `TRANSITION_ROLE_DENIED: Verified actor roles [${verifiedRoles.join(',')}] cannot transition ${params.entityName} to "${params.targetState}"`
    );
  }

  if (matchingRule.guard) {
    const verdict = matchingRule.guard(params.context);
    if (!verdict.ok) {
      throw new Error(`BUSINESS_INVARIANT_REJECTED: ${verdict.reason ?? 'Guard predicate failed'}`);
    }
  }

  const nextVersion = params.expectedVersion + 1;
  const auditEvent = `${params.entityName.toLowerCase()}.transitioned.${params.currentState.toLowerCase()}_to_${params.targetState.toLowerCase()}`;

  // DEVIL-11 Fix: Enforce conditional database update (WHERE tenant_id=$1 AND id=$2 AND state=$3 AND version=$4)
  // and verify affected rowCount === 1 so concurrent transitions cannot overwrite each other!
  const writeResult = await params.persistTransitionConditionally({
    tenantId: params.tenantId,
    entityId: params.entityId,
    expectedCurrentState: params.currentState,
    expectedVersion: params.expectedVersion,
    nextState: params.targetState,
    nextVersion,
    auditEvent,
  });

  if (writeResult.updatedRowCount !== 1) {
    throw new Error(
      `STATE_CONFLICT_CONCURRENT_MODIFICATION: Conditional update for ${params.entityName} (${params.entityId}) at v${params.expectedVersion} affected ${writeResult.updatedRowCount} rows`
    );
  }

  return {
    nextState: params.targetState,
    nextVersion,
    auditEvent,
  };
}

export interface JournalPostingLine {
  accountId: string;
  direction: 'DEBIT' | 'CREDIT';
  amountMinor: bigint;
  currencyCode: string;
}

export function validateBalancedDoubleEntryJournal(params: {
  journalId: string;
  tenantId: string;
  idempotencyKey: string;
  postings: readonly JournalPostingLine[];
}): {
  currencyCode: string;
  totalDebitMinor: bigint;
  totalCreditMinor: bigint;
  sortedAccountIds: string[];
} {
  if (!params.tenantId || params.tenantId.trim().length === 0) {
    throw new Error('LEDGER_REJECTED: tenantId is mandatory');
  }
  if (!params.idempotencyKey || !/^[a-zA-Z0-9_.:-]{8,128}$/.test(params.idempotencyKey)) {
    throw new Error('LEDGER_REJECTED: idempotencyKey (8..128 safe chars) is mandatory');
  }
  if (params.postings.length < 2 || params.postings.length > 500) {
    throw new Error('LEDGER_REJECTED: Double-entry journal requires between 2 and 500 posting lines');
  }

  const currencyCode = params.postings[0].currencyCode;
  getCurrencyExponentStrict(currencyCode);

  let totalDebitMinor = BigInt(0);
  let totalCreditMinor = BigInt(0);
  const debitAccounts = new Set<string>();
  const creditAccounts = new Set<string>();

  for (const line of params.postings) {
    if (line.currencyCode !== currencyCode) {
      throw new Error('LEDGER_REJECTED: Cross-currency postings require an explicit FX clearing pair');
    }
    if (!line.accountId || line.accountId.trim().length === 0) {
      throw new Error('LEDGER_REJECTED: accountId cannot be empty');
    }
    if (line.amountMinor <= BigInt(0)) {
      throw new Error(`LEDGER_REJECTED: Posting amount for account "${line.accountId}" must be > 0n`);
    }
    assertPgBigIntRange(line.amountMinor, `posting[${line.accountId}].amountMinor`, { maxSafeInput: true });

    // CRITICAL: Explicitly validate 'DEBIT' vs 'CREDIT' (never treat unknown strings as 'CREDIT'!)
    const rawDirection: string = line.direction;
    if (rawDirection === 'DEBIT') {
      totalDebitMinor += line.amountMinor;
      assertPgBigIntRange(totalDebitMinor, 'totalDebitMinor');
      debitAccounts.add(line.accountId);
    } else if (rawDirection === 'CREDIT') {
      totalCreditMinor += line.amountMinor;
      assertPgBigIntRange(totalCreditMinor, 'totalCreditMinor');
      creditAccounts.add(line.accountId);
    } else {
      throw new Error(`LEDGER_REJECTED: Invalid posting direction "${String(rawDirection)}"`);
    }
  }

  for (const acc of debitAccounts) {
    if (creditAccounts.has(acc)) {
      throw new Error(`LEDGER_REJECTED: Account "${acc}" cannot be both debited and credited in the same journal`);
    }
  }

  if (totalDebitMinor !== totalCreditMinor) {
    throw new Error(
      `LEDGER_UNBALANCED_ERROR: Total debits (${totalDebitMinor}) !== total credits (${totalCreditMinor}) ${currencyCode}`
    );
  }

  const sortedAccountIds = Array.from(new Set([...debitAccounts, ...creditAccounts])).sort();
  return { currencyCode, totalDebitMinor, totalCreditMinor, sortedAccountIds };
}

export interface LedgerAccountRow {
  accountId: string;
  tenantId: string;
  currencyCode: string;
  status: 'ACTIVE' | 'FROZEN' | 'CLOSED';
  normalBalance: 'DEBIT' | 'CREDIT'; // Mandatory: 'DEBIT' for Asset/Expense; 'CREDIT' for Liability/Equity/Revenue
  balanceMinor: bigint;
  version: number;
  allowNegativeBalance: boolean;
}

export interface LedgerTransactionPort {
  runInTransaction<T>(
    fn: (tx: {
      findJournalByIdempotencyKey: (
        tenantId: string,
        idempotencyKey: string
      ) => Promise<{
        journalId: string;
        totalDebitMinor: bigint;
        currencyCode: string;
        requestHash: string;
      } | null>;
      lockAccountsSortedForUpdate: (sortedAccountIds: readonly string[]) => Promise<LedgerAccountRow[]>;
      insertJournalAndUpdateBalances: (data: {
        journalId: string;
        tenantId: string;
        idempotencyKey: string;
        requestHash: string;
        currencyCode: string;
        totalDebitMinor: bigint;
        postings: readonly JournalPostingLine[];
        expectedAccountVersions: ReadonlyMap<string, number>;
        updatedBalances: ReadonlyMap<string, bigint>;
      }) => Promise<{ updatedAccountCount: number }>;
    }) => Promise<T>
  ): Promise<T>;
}

export function computeJournalRequestHash(params: {
  tenantId: string;
  idempotencyKey: string;
  postings: readonly JournalPostingLine[];
}): string {
  const canonicalPayload = JSON.stringify({
    tenantId: params.tenantId,
    idempotencyKey: params.idempotencyKey,
    postings: params.postings.map((p) => ({
      accountId: p.accountId,
      direction: p.direction,
      amountMinor: p.amountMinor.toString(),
      currencyCode: p.currencyCode,
    })),
  });
  return crypto
    .createHash('sha256')
    .update(canonicalPayload, 'utf8')
    .digest('hex');
}

/**
 * Atomic Double-Entry Journal Persistence with Tenant-Account Ownership,
 * Normal-Balance Sign Enforcement (Asset DEBIT-normal vs Liability CREDIT-normal),
 * Conditional Version Verification, and Idempotency Payload-Hash Enforcement (DEVIL-10 & DEVIL-11).
 */
export async function persistBalancedJournalAtomically(params: {
  journalId: string;
  tenantId: string;
  idempotencyKey: string;
  postings: readonly JournalPostingLine[];
  ledgerPort: LedgerTransactionPort;
}): Promise<{
  journalId: string;
  currencyCode: string;
  totalDebitMinor: bigint;
  replayedIdempotent: boolean;
}> {
  const validated = validateBalancedDoubleEntryJournal(params);
  const requestHash = computeJournalRequestHash(params);

  return params.ledgerPort.runInTransaction(async (tx) => {
    // 1. Check unique (tenant_id, idempotency_key) inside the transaction and verify payload hash match!
    const existing = await tx.findJournalByIdempotencyKey(params.tenantId, params.idempotencyKey);
    if (existing) {
      if (!existing.requestHash || existing.requestHash !== requestHash) {
        throw new Error(
          `LEDGER_IDEMPOTENCY_PAYLOAD_MISMATCH: Idempotency key "${params.idempotencyKey}" is missing a verified requestHash or was already used with a different journal payload`
        );
      }
      if (
        existing.totalDebitMinor !== validated.totalDebitMinor ||
        existing.currencyCode !== validated.currencyCode
      ) {
        throw new Error(
          `LEDGER_IDEMPOTENCY_PAYLOAD_MISMATCH: Idempotency key "${params.idempotencyKey}" amount/currency mismatch`
        );
      }
      return {
        journalId: existing.journalId,
        currencyCode: existing.currencyCode,
        totalDebitMinor: existing.totalDebitMinor,
        replayedIdempotent: true,
      };
    }

    // 2. Lock all referenced accounts in deterministic lexicographical order (prevents deadlocks)
    const lockedAccounts = await tx.lockAccountsSortedForUpdate(validated.sortedAccountIds);
    const accountMap = new Map<string, LedgerAccountRow>();
    const expectedAccountVersions = new Map<string, number>();
    for (const acc of lockedAccounts) {
      accountMap.set(acc.accountId, acc);
      expectedAccountVersions.set(acc.accountId, acc.version ?? 0);
    }

    // 3. Enforce tenant ownership, currency match, normalBalance presence, and active status on every account
    for (const accountId of validated.sortedAccountIds) {
      const acc = accountMap.get(accountId);
      if (!acc) {
        throw new Error(`LEDGER_ACCOUNT_NOT_FOUND: Account "${accountId}" does not exist`);
      }
      if (acc.tenantId !== params.tenantId) {
        throw new Error(
          `LEDGER_CROSS_TENANT_ACCOUNT_DENIED: Account "${accountId}" does not belong to tenant "${params.tenantId}"`
        );
      }
      if (acc.currencyCode !== validated.currencyCode) {
        throw new Error(
          `LEDGER_CURRENCY_MISMATCH: Account "${accountId}" currency (${acc.currencyCode}) !== journal currency (${validated.currencyCode})`
        );
      }
      if (acc.status !== 'ACTIVE') {
        throw new Error(`LEDGER_ACCOUNT_INACTIVE: Account "${accountId}" is ${acc.status}`);
      }
      if (acc.normalBalance !== 'DEBIT' && acc.normalBalance !== 'CREDIT') {
        throw new Error(
          `LEDGER_INVALID_NORMAL_BALANCE: Account "${accountId}" must declare normalBalance 'DEBIT' or 'CREDIT'`
        );
      }
    }

    // 4. Compute new account balances respecting each account's normalBalance ('DEBIT' vs 'CREDIT')
    // and enforce overdraft / PostgreSQL BIGINT bounds
    const updatedBalances = new Map<string, bigint>();
    for (const acc of lockedAccounts) {
      updatedBalances.set(acc.accountId, acc.balanceMinor);
    }

    for (const line of params.postings) {
      const currentBal = updatedBalances.get(line.accountId)!;
      const accMeta = accountMap.get(line.accountId)!;
      const normalSide = accMeta.normalBalance;
      const delta = line.direction === normalSide ? line.amountMinor : -line.amountMinor;
      const nextBal = currentBal + delta;
      assertPgBigIntRange(nextBal, `account[${line.accountId}].balanceMinor`, { allowNegative: true });

      if (!accMeta.allowNegativeBalance && nextBal < BigInt(0)) {
        throw new Error(`LEDGER_INSUFFICIENT_FUNDS: Account "${line.accountId}" balance would become negative (${nextBal})`);
      }
      updatedBalances.set(line.accountId, nextBal);
    }

    // 5. Atomically insert journal header, posting lines, and conditionally update account balances + versions
    const writeRes = await tx.insertJournalAndUpdateBalances({
      journalId: params.journalId,
      tenantId: params.tenantId,
      idempotencyKey: params.idempotencyKey,
      requestHash,
      currencyCode: validated.currencyCode,
      totalDebitMinor: validated.totalDebitMinor,
      postings: params.postings,
      expectedAccountVersions,
      updatedBalances,
    });

    if (writeRes.updatedAccountCount !== validated.sortedAccountIds.length) {
      throw new Error(
        `LEDGER_CONCURRENT_VERSION_CONFLICT: Expected to update ${validated.sortedAccountIds.length} accounts, but updated ${writeRes.updatedAccountCount}`
      );
    }

    return {
      journalId: params.journalId,
      currencyCode: validated.currencyCode,
      totalDebitMinor: validated.totalDebitMinor,
      replayedIdempotent: false,
    };
  });
}
