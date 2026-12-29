import { AromValidationError } from './errors.js';

export function assertNonEmptyString(value: unknown, field: string): asserts value is string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new AromValidationError(`"${field}" must be a non-empty string.`);
  }
}

export function assertFiniteNumber(value: unknown, field: string): asserts value is number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new AromValidationError(`"${field}" must be a finite number.`);
  }
}

export function assertRange(value: number, min: number, max: number, field: string): void {
  assertFiniteNumber(value, field);
  if (value < min || value > max) {
    throw new AromValidationError(`"${field}" must be between ${min} and ${max}, got ${value}.`);
  }
}

export function assertPositiveInt(value: number, field: string, max = Number.MAX_SAFE_INTEGER): void {
  if (!Number.isInteger(value) || value < 1 || value > max) {
    throw new AromValidationError(`"${field}" must be an integer between 1 and ${max}, got ${value}.`);
  }
}

export function assertStringArray(value: unknown, field: string): asserts value is string[] {
  if (!Array.isArray(value) || value.some(item => typeof item !== 'string')) {
    throw new AromValidationError(`"${field}" must be an array of strings.`);
  }
}

export function buildQueryString(params?: Record<string, string | number | boolean | undefined | null>): string {
  if (!params) return '';
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null) {
      search.set(key, String(value));
    }
  }
  const qs = search.toString();
  return qs ? `?${qs}` : '';
}
