import { describe, expect, it } from 'vitest';
import { groupByType } from './group';

describe('groupByType', () => {
	it('orders types and keeps record order within each', () => {
		const records = ['TLSA', 'A', 'SOA', 'HINFO', 'NS', 'A'].map((type, id) => ({ type, id }));

		const groups = groupByType(records);

		expect(groups.map((g) => g.type)).toEqual(['SOA', 'NS', 'A', 'HINFO', 'TLSA']);
		expect(groups[2].records.map((r) => r.id)).toEqual([1, 5]);
	});
});
