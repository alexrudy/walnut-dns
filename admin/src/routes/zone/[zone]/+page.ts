import { getZone } from '#lib/walnut.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, params }) => {
	return { zone: await getZone(fetch, params.zone) };
};
