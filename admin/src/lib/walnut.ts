import { error } from '@sveltejs/kit';
import type { ToggleableStatus, Zone, ZoneSummary } from '#lib/types.ts';

type Fetch = typeof fetch;

async function request(fetch: Fetch, path: string, init?: RequestInit): Promise<Response> {
	let response: Response;
	try {
		response = await fetch(`/api/zone/${path}`, init);
	} catch (cause) {
		console.error('walnut-api request failed', cause);
		error(502, 'Unable to reach the walnut-api server');
	}

	if (response.status === 404) error(404, 'Not found');
	if (!response.ok) {
		console.error(`walnut-api responded ${response.status} for ${path}`);
		error(502, `walnut-api responded with ${response.status}`);
	}
	return response;
}

/** All zones, without records. */
export async function listZones(fetch: Fetch): Promise<ZoneSummary[]> {
	const response = await request(fetch, '');
	return response.json();
}

/** A single zone, including its records. */
export async function getZone(fetch: Fetch, id: string): Promise<Zone> {
	const response = await request(fetch, encodeURIComponent(id));
	return response.json();
}

export async function setZoneStatus(
	fetch: Fetch,
	id: string,
	status: ToggleableStatus
): Promise<void> {
	await request(fetch, encodeURIComponent(id), {
		method: 'PATCH',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify({ status })
	});
}
