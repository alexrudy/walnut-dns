<script lang="ts">
	import { invalidateAll } from '$app/navigation';
	import { isHttpError } from '@sveltejs/kit';
	import type { Zone } from '#lib/types.ts';
	import { updateZone } from '#lib/walnut.ts';

	let { zone }: { zone: Zone } = $props();

	let zoneType = $derived(zone.zone_type);
	let allowAxfr = $derived(zone.allow_axfr);
	let changed = $derived(zoneType !== zone.zone_type || allowAxfr !== zone.allow_axfr);
	let pending = $state(false);
	let message = $state('');

	async function save(event: SubmitEvent) {
		event.preventDefault();
		pending = true;
		message = '';
		try {
			await updateZone(fetch, zone.id, { zone_type: zoneType, allow_axfr: allowAxfr });
			await invalidateAll();
		} catch (cause) {
			message = isHttpError(cause) ? cause.body.message : 'Unable to update the zone';
		} finally {
			pending = false;
		}
	}
</script>

<form onsubmit={save} class="mb-6 rounded-lg border border-gray-200 bg-white p-4 text-sm">
	<div class="flex flex-wrap items-end gap-6">
		<label>
			<span class="block text-gray-500">Type</span>
			<select bind:value={zoneType} class="rounded-md border-gray-300 text-sm">
				<option>Primary</option>
				<option>Secondary</option>
				<option>External</option>
			</select>
		</label>
		<div>
			<span class="block text-gray-500">Class</span>
			<span class="block py-2">{zone.dns_class}</span>
		</div>
		<div>
			<span class="block text-gray-500">Origin</span>
			<span class="block py-2 font-mono">{zone.origin}</span>
		</div>
		<label class="flex items-center gap-2 py-2">
			<input type="checkbox" bind:checked={allowAxfr} class="rounded border-gray-300" />
			Allow zone transfers (AXFR)
		</label>
		<button
			type="submit"
			disabled={pending || !changed}
			class="ml-auto rounded-md border border-gray-300 px-3 py-1 font-medium hover:bg-gray-50 disabled:opacity-50"
		>
			Save settings
		</button>
	</div>
	{#if message}
		<p role="alert" class="mt-2 text-red-700">{message}</p>
	{/if}
</form>
