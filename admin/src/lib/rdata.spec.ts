import { describe, expect, it } from 'vitest';
import { formatRData } from './rdata';

describe('formatRData', () => {
	it('renders bare strings (A, AAAA, NS, ...)', () => {
		expect(formatRData({ type: 'A', data: '192.0.2.1' })).toBe('192.0.2.1');
	});

	it('renders objects in field order (SOA, MX, ...)', () => {
		expect(
			formatRData({ type: 'MX', data: { preference: 10, exchange: 'mail.example.com.' } })
		).toBe('10 mail.example.com.');
	});

	it('decodes TXT byte strings', () => {
		const bytes = Array.from(new TextEncoder().encode('v=spf1 -all'));
		expect(formatRData({ type: 'TXT', data: { txt_data: [bytes] } })).toBe('"v=spf1 -all"');
	});
});
