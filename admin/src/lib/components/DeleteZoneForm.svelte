<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { isHttpError } from '@sveltejs/kit';
	import type { Zone } from '#lib/types.ts';
	import { deleteZone } from '#lib/walnut.ts';

	let { zone }: { zone: Zone } = $props();

	let typed = $state('');
	// The trailing dot is easy to leave off.
	let confirmed = $derived(
		typed.trim().toLowerCase().replace(/\.$/, '') === zone.name.toLowerCase().replace(/\.$/, '')
	);
	let pending = $state(false);
	let message = $state('');

	async function remove(event: SubmitEvent) {
		event.preventDefault();
		if (!confirmed) return;
		pending = true;
		message = '';
		try {
			await deleteZone(fetch, zone.id);
			await goto(resolve('/'));
		} catch (cause) {
			message = isHttpError(cause) ? cause.body.message : 'Unable to delete the zone';
		} finally {
			pending = false;
		}
	}
</script>

<form
	onsubmit={remove}
	class="mt-8 rounded-lg border border-red-300 bg-white p-4 text-sm dark:border-red-900 dark:bg-gray-900"
>
	<h2 class="text-lg font-semibold">Delete zone</h2>
	<p class="mb-3 text-gray-500 dark:text-gray-400">
		This permanently deletes the zone and all of its records.
	</p>
	<div class="flex flex-wrap items-end gap-3">
		<label>
			<span class="block text-xs text-gray-500 dark:text-gray-400">
				Type <span class="font-mono">{zone.name}</span> to confirm
			</span>
			<input
				bind:value={typed}
				autocomplete="off"
				class="w-64 rounded-md border-gray-300 font-mono text-sm dark:border-gray-700"
			/>
		</label>
		<button
			type="submit"
			disabled={pending || !confirmed}
			class="rounded-md bg-red-700 px-3 py-2 font-medium text-white hover:bg-red-800 disabled:opacity-50"
		>
			Delete zone
		</button>
	</div>
	{#if message}
		<p role="alert" class="mt-2 text-red-700 dark:text-red-400">{message}</p>
	{/if}
</form>
