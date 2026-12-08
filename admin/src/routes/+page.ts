import { listZones } from '#lib/walnut.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, url }) => {
	const q = url.searchParams.get('q')?.trim() ?? '';
	const needle = q.toLowerCase();

	const all = await listZones(fetch);
	const zones = needle ? all.filter((zone) => zone.name.toLowerCase().includes(needle)) : all;

	return { q, zones, total: all.length };
};
