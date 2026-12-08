import type { DnsRecord } from './types';

const decoder = new TextDecoder();

function isBytes(value: unknown): value is number[] {
	return Array.isArray(value) && value.every((v) => Number.isInteger(v) && v >= 0 && v <= 255);
}

function flatten(value: unknown): string {
	if (value === null || value === undefined) return '';
	if (typeof value === 'string') return value;
	if (typeof value === 'number' || typeof value === 'boolean') return String(value);
	if (Array.isArray(value)) return value.map(flatten).join(' ');
	// Objects (e.g. MX, SOA) serialize their fields in presentation order.
	return Object.values(value).map(flatten).join(' ');
}

/**
 * Render a record's `data` for display, approximating zone file format.
 *
 * The API serializes each RData type differently (`A` is a bare string, `MX` is
 * an object, `TXT` is arrays of bytes), so this is intentionally generic.
 */
export function formatRData(record: Pick<DnsRecord, 'type' | 'data'>): string {
	const { type, data } = record;

	if (type === 'TXT' && typeof data === 'object' && data !== null && 'txt_data' in data) {
		const strings = (data as { txt_data: unknown }).txt_data;
		if (Array.isArray(strings)) {
			return strings
				.map((s) => (isBytes(s) ? `"${decoder.decode(new Uint8Array(s))}"` : flatten(s)))
				.join(' ');
		}
	}

	return flatten(data);
}
