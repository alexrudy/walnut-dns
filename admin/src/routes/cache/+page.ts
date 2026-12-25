import { listAnswers, listDelegations } from '#lib/walnut.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, url }) => {
	const q = url.searchParams.get('q')?.trim() ?? '';
	const [answers, delegations] = await Promise.all([
		listAnswers(fetch, q),
		listDelegations(fetch, q)
	]);
	return { q, answers, delegations };
};
