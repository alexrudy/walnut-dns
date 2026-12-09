import { error } from '@sveltejs/kit';
import type { DnsRecord, RecordInput, ToggleableStatus, Zone, ZoneSettings } from '#lib/types.ts';

type Fetch = typeof fetch;

async function request(fetch: Fetch, path: string, init?: RequestInit): Promise<Response> {
	let response: Response;
	try {
		response = await fetch(`/api/zone/${path}`, init);
	} catch (cause) {
		console.error('walnut-api request failed', cause);
		error(502, 'Unable to reach the walnut-api server');
	}

	// Rejected changes explain themselves in the body.
	if (response.status >= 400 && response.status < 500) {
		const fallback = response.status === 404 ? 'Not found' : `Rejected (${response.status})`;
		error(response.status, (await response.text()) || fallback);
	}
	if (!response.ok) {
		console.error(`walnut-api responded ${response.status} for ${path}`);
		error(502, `walnut-api responded with ${response.status}`);
	}
	return response;
}

/** All zones, without records. */
export async function listZones(fetch: Fetch): Promise<Zone[]> {
	const response = await request(fetch, '');
	return response.json();
}

/** A single zone. */
export async function getZone(fetch: Fetch, id: string): Promise<Zone> {
	const response = await request(fetch, encodeURIComponent(id));
	return response.json();
}

function send(fetch: Fetch, method: string, path: string, body: unknown): Promise<Response> {
	return request(fetch, path, {
		method,
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify(body)
	});
}

export async function updateZone(
	fetch: Fetch,
	id: string,
	changes: Partial<ZoneSettings> & { status?: ToggleableStatus }
): Promise<void> {
	await send(fetch, 'PATCH', encodeURIComponent(id), changes);
}

export async function listRecords(fetch: Fetch, id: string): Promise<DnsRecord[]> {
	const response = await request(fetch, `${encodeURIComponent(id)}/records`);
	return response.json();
}

/** Remove a record, add one, or both at once to replace it. */
export async function changeRecord(
	fetch: Fetch,
	zone: string,
	change: { remove?: string; add?: RecordInput }
): Promise<void> {
	await send(fetch, 'POST', `${encodeURIComponent(zone)}/records`, change);
}
