import { error } from '@sveltejs/kit';
import type {
	CachedAnswer,
	CachedDelegation,
	DnsRecord,
	Flushed,
	FlushScope,
	Listing,
	NewZone,
	RecordInput,
	ToggleableStatus,
	Zone,
	ZoneSettings
} from '#lib/types.ts';

type Fetch = typeof fetch;

async function api(fetch: Fetch, path: string, init?: RequestInit): Promise<Response> {
	let response: Response;
	try {
		response = await fetch(`/api/${path}`, init);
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

/** A request about zones. */
function request(fetch: Fetch, path: string, init?: RequestInit): Promise<Response> {
	return api(fetch, `zone/${path}`, init);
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

export async function createZone(fetch: Fetch, zone: NewZone): Promise<Zone> {
	const response = await send(fetch, 'POST', '', zone);
	return response.json();
}

/** Delete a zone and all of its records. */
export async function deleteZone(fetch: Fetch, id: string): Promise<void> {
	await request(fetch, encodeURIComponent(id), { method: 'DELETE' });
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

/** Unexpired cached answers whose name contains `q`. */
export async function listAnswers(fetch: Fetch, q: string): Promise<Listing<CachedAnswer>> {
	const response = await api(fetch, `cache/answers?${new URLSearchParams({ q })}`);
	return response.json();
}

export async function listDelegations(fetch: Fetch, q: string): Promise<Listing<CachedDelegation>> {
	const response = await api(fetch, `cache/delegations?${new URLSearchParams({ q })}`);
	return response.json();
}

export async function flushCache(fetch: Fetch, scope: FlushScope): Promise<Flushed> {
	const response = await api(fetch, 'cache/flush', {
		method: 'POST',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify(scope)
	});
	return response.json();
}
