import { getZone, listRecords } from '#lib/walnut.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, params }) => {
	const [zone, records] = await Promise.all([
		getZone(fetch, params.zone),
		listRecords(fetch, params.zone)
	]);
	return { zone, records };
};
