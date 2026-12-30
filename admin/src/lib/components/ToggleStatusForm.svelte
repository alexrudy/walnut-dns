<script lang="ts">
	import { invalidateAll } from '$app/navigation';
	import { isHttpError } from '@sveltejs/kit';
	import type { ZoneStatus } from '#lib/types.ts';
	import { updateZone } from '#lib/walnut.ts';

	let { id, status }: { id: string; status: ZoneStatus } = $props();

	let next = $derived<'Active' | 'Inactive'>(status === 'Active' ? 'Inactive' : 'Active');
	let pending = $state(false);
	let message = $state('');

	async function toggle(event: SubmitEvent) {
		event.preventDefault();
		pending = true;
		message = '';
		try {
			await updateZone(fetch, id, { status: next });
			await invalidateAll();
		} catch (cause) {
			message = isHttpError(cause) ? cause.body.message : 'Unable to update the zone';
		} finally {
			pending = false;
		}
	}
</script>

<!-- External zones are managed elsewhere and can't be toggled. -->
{#if status !== 'External'}
	<form onsubmit={toggle}>
		<button
			type="submit"
			disabled={pending}
			class="rounded-md border border-gray-300 px-3 py-1 text-sm font-medium hover:bg-gray-50 disabled:opacity-50 dark:border-gray-700 dark:hover:bg-gray-800"
		>
			{status === 'Active' ? 'Deactivate' : 'Activate'}
		</button>
		{#if message}
			<p role="alert" class="mt-1 text-xs text-red-700 dark:text-red-400">{message}</p>
		{/if}
	</form>
{/if}
