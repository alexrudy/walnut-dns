// Zone infrastructure first, then the common types. Anything else follows alphabetically.
const order = ['SOA', 'NS', 'A', 'AAAA', 'CNAME', 'ANAME', 'MX', 'TXT', 'SRV', 'CAA', 'PTR'];

function rank(type: string): number {
	const index = order.indexOf(type);
	return index === -1 ? order.length : index;
}

/** Group records by type, keeping their order within each group. */
export function groupByType<T extends { type: string }>(
	records: T[]
): { type: string; records: T[] }[] {
	return [...Map.groupBy(records, (record) => record.type)]
		.map(([type, records]) => ({ type, records }))
		.sort((a, b) => rank(a.type) - rank(b.type) || a.type.localeCompare(b.type));
}
